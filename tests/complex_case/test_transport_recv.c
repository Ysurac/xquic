/**
 * @copyright Copyright (c) 2026, Alibaba Group Holding Limited
 */
#include <arpa/inet.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "complex_case_common.h"
#include "src/transport/xqc_conn.h"
#include "src/transport/xqc_engine.h"
#include "src/transport/xqc_frame_parser.h"
#include "src/transport/xqc_packet_out.h"
#include "src/transport/xqc_send_ctl.h"
#include "src/transport/xqc_send_queue.h"
#include "src/transport/xqc_stream.h"

#define TR_PATH_NORMAL 749
#define TR_PATH_FULL 750
#define TR_CONN_DUPLICATE 755
#define TR_CONN_NEW 756
#define TR_STREAM_DUPLICATE 757
#define TR_CONN_WINDOW 758
#define TR_STREAM_NEW 759

/* case 758: the server's node cap and its window, 512 bytes a node */
#define TR_WINDOW_FRAMES 2048
#define TR_WINDOW_BYTES (TR_WINDOW_FRAMES * 512)

#define TR_CHECK(expr)                                                         \
    do {                                                                       \
        if (!(expr)) {                                                         \
            fprintf(stderr, "line %d: %s\n", __LINE__, #expr);                 \
            goto fail;                                                         \
        }                                                                      \
    } while (0)

typedef struct {
    xqc_complex_case_engine_t base;
    xqc_connection_t         *conn;
    int                       handshake;
    int                       closing_error;
    int                       read_enabled;
    size_t                    read_bytes;
    unsigned char             last_byte;
} tr_endpoint_t;

static int
tr_accept(xqc_engine_t *engine, xqc_connection_t *conn, const xqc_cid_t *cid,
          void *data)
{
    xqc_conn_set_transport_user_data(conn, data);
    xqc_conn_set_alp_user_data(conn, data);
    return XQC_OK;
}

static int
tr_create(xqc_connection_t *conn, const xqc_cid_t *cid, void *data,
          void *proto_data)
{
    ((tr_endpoint_t *)data)->conn = conn;
    xqc_conn_set_alp_user_data(conn, data);
    return XQC_OK;
}

static int
tr_close(xqc_connection_t *conn, const xqc_cid_t *cid, void *data,
         void *proto_data)
{
    ((tr_endpoint_t *)data)->conn = NULL;
    return XQC_OK;
}

static int
tr_closing(xqc_connection_t *conn, const xqc_cid_t *cid, xqc_int_t error,
           void *data)
{
    ((tr_endpoint_t *)data)->closing_error = XQC_CONN_ERR_CODE(error);
    return XQC_OK;
}

static void
tr_handshake(xqc_connection_t *conn, void *data, void *proto_data)
{
    ((tr_endpoint_t *)data)->handshake = 1;
}

static int
tr_stream_create(xqc_stream_t *stream, void *data)
{
    xqc_stream_set_user_data(stream, xqc_get_conn_user_data_by_stream(stream));
    return XQC_OK;
}

static int
tr_stream_noop(xqc_stream_t *stream, void *data)
{
    return XQC_OK;
}

static int
tr_stream_read(xqc_stream_t *stream, void *data)
{
    tr_endpoint_t *ep = data;
    if (!ep->read_enabled) {
        return XQC_OK;
    }
    unsigned char buf[64], fin = 0;
    ssize_t       n;
    while ((n = xqc_stream_recv(stream, buf, sizeof(buf), &fin)) > 0) {
        ep->read_bytes += n;
        ep->last_byte = buf[n - 1];
    }
    return n == -XQC_EAGAIN || n == 0 ? XQC_OK : (int)n;
}

static void
tr_log_write_err(xqc_log_level_t lvl, const void *buf, size_t size,
                 void *engine_user_data)
{
    fprintf(stderr, "[xqc-log]|lvl:%d|", lvl);
    fwrite(buf, 1, size, stderr);
    fputc('\n', stderr);
}

static int
tr_init(tr_endpoint_t *ep, xqc_engine_type_t type)
{
    xqc_config_t              config;
    xqc_engine_ssl_config_t   ssl = {0};
    xqc_engine_callback_t     engine_cbs;
    xqc_transport_callbacks_t transport_cbs;
    xqc_app_proto_callbacks_t app = {0};
    struct sockaddr_in        addr = {0};
    ep->base.socket.fd = -1;
    ep->base.user_data = ep;
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (xqc_complex_case_make_socket(&ep->base, (struct sockaddr *)&addr,
                                     sizeof(addr))
        != 0)
    {
        return -1;
    }
    xqc_engine_get_default_config(&config, type);
    config.cfg_log_level = XQC_LOG_ERROR;
    ssl.ciphers = XQC_TLS_CIPHERS;
    ssl.groups = XQC_TLS_GROUPS;
    if (type == XQC_ENGINE_SERVER) {
        ssl.private_key_file = "./server.key";
        ssl.cert_file = "./server.crt";
    }
    xqc_complex_case_init_engine_callbacks(&engine_cbs);
    engine_cbs.log_callbacks.xqc_log_write_err = tr_log_write_err;
    xqc_complex_case_init_transport_callbacks(&transport_cbs);
    transport_cbs.server_accept = tr_accept;
    transport_cbs.conn_closing = tr_closing;
    ep->base.engine = xqc_engine_create(type, &config, &ssl, &engine_cbs,
                                        &transport_cbs, ep);
    if (ep->base.engine == NULL) {
        return -1;
    }
    app.conn_cbs.conn_create_notify = tr_create;
    app.conn_cbs.conn_close_notify = tr_close;
    app.conn_cbs.conn_handshake_finished = tr_handshake;
    app.stream_cbs.stream_create_notify = tr_stream_create;
    app.stream_cbs.stream_close_notify = tr_stream_noop;
    app.stream_cbs.stream_write_notify = tr_stream_noop;
    app.stream_cbs.stream_read_notify = tr_stream_read;
    return xqc_engine_register_alpn(ep->base.engine, "transport", 9, &app,
                                    NULL);
}

static void
tr_pump(tr_endpoint_t *client, tr_endpoint_t *server, int ms)
{
    xqc_complex_case_engine_t *engines[] = {&client->base, &server->base};
    xqc_complex_case_pump(engines, 2, ms);
}

static int
tr_add_byte(xqc_packet_out_t *po, uint64_t sid, uint64_t offset)
{
    const unsigned char data = 'x';
    size_t              written = 0;
    ssize_t n = xqc_gen_stream_frame(po, sid, offset, 0, &data, 1, &written);
    if (n < 0 || written != 1) {
        return -1;
    }
    po->po_used_size += n;
    return 0;
}

static xqc_packet_number_t
tr_send(tr_endpoint_t *client, xqc_packet_out_t *po)
{
    xqc_send_queue_move_to_high_pri(&po->po_list,
                                    client->conn->conn_send_queue);
    xqc_engine_remove_wakeup_queue(client->base.engine, client->conn);
    xqc_engine_add_active_queue(client->base.engine, client->conn);
    xqc_engine_main_logic(client->base.engine);
    return po->po_pkt.pkt_num;
}

/*
 * 从真实 UDP 接收加密包，使用连接的完整解密、帧处理和 ACK 记账路径。
 * 此处暂缓 main_logic，允许在应用读取及发送 ACK 前检查入队状态。
 */
static int
tr_receive(tr_endpoint_t *server)
{
    unsigned char buf[65536];
    struct pollfd pfd = {server->base.socket.fd, POLLIN, 0};
    if (poll(&pfd, 1, 1000) != 1) {
        return -XQC_EAGAIN;
    }
    ssize_t n
        = recvfrom(server->base.socket.fd, buf, sizeof(buf), 0, NULL, NULL);
    if (n <= 0) {
        return -XQC_EAGAIN;
    }
    return xqc_conn_process_packet(server->conn, buf, n,
                                   xqc_complex_case_now_us());
}

static int
tr_response_count(tr_endpoint_t *server)
{
    int              count = 0;
    xqc_list_head_t *pos;
    xqc_list_for_each(
        pos, &server->conn->conn_send_queue->sndq_send_packets_high_pri)
    {
        xqc_packet_out_t *po = xqc_list_entry(pos, xqc_packet_out_t, po_list);
        if (po->po_frame_types & XQC_FRAME_BIT_PATH_RESPONSE) {
            count++;
        }
    }
    return count;
}

/* Send through flow control until the server read `total`, for `ms` ms. */
static void
tr_send_until(tr_endpoint_t *client, tr_endpoint_t *server,
              xqc_stream_t *stream, uint64_t *sent, uint64_t total, int ms)
{
    static unsigned char data[16384];
    for (int t = 0; t < ms && server->read_bytes < total; t += 10) {
        ssize_t n = 1;
        while (n > 0 && *sent < total && client->conn != NULL) {
            n = xqc_stream_send(stream, data,
                                xqc_min(sizeof(data), total - *sent), 0);
            *sent += n > 0 ? n : 0;
        }
        tr_pump(client, server, 10);
    }
}

static int
tr_run(int id)
{
    tr_endpoint_t         client = {0}, server = {0};
    xqc_conn_ssl_config_t ssl = {0};
    xqc_stream_t         *stream, *received;
    xqc_packet_out_t     *po;
    xqc_packet_number_t   pn;
    uint64_t              count;
    int                   rc = 1;
    client.base.socket.fd = server.base.socket.fd = -1;
    TR_CHECK(tr_init(&server, XQC_ENGINE_SERVER) == XQC_OK);
    TR_CHECK(tr_init(&client, XQC_ENGINE_CLIENT) == XQC_OK);
    if (id == TR_CONN_WINDOW) {
        server.base.engine->default_conn_settings.max_buffered_stream_frames
            = TR_WINDOW_FRAMES;
    }
    const xqc_cid_t *cid = xqc_connect(
        client.base.engine, &client.base.engine->default_conn_settings, NULL, 0,
        "localhost", 0, &ssl, (struct sockaddr *)&server.base.local,
        server.base.locallen, "transport", &client);
    TR_CHECK(cid != NULL);
    client.base.cid = *cid;
    xqc_usec_t deadline = xqc_complex_case_now_us() + 5000000;
    while ((!client.handshake || !server.handshake)
           && xqc_complex_case_now_us() < deadline)
    {
        tr_pump(&client, &server, 10);
    }
    TR_CHECK(client.handshake && server.handshake);
    tr_pump(&client, &server, 100);
    stream = xqc_stream_create(client.base.engine, &client.base.cid, NULL,
                               &client);
    TR_CHECK(stream != NULL);
    uint64_t sid = stream->stream_id;
    if (id == TR_PATH_NORMAL || id == TR_PATH_FULL) {
        po = xqc_write_new_packet(client.conn, XQC_PTYPE_SHORT_HEADER);
        TR_CHECK(po != NULL);
        unsigned char *p = po->po_buf + po->po_used_size;
        *p++ = 0x1a;
        memset(p, 0x55, XQC_PATH_CHALLENGE_DATA_LEN);
        memcpy(client.conn->conn_initial_path->path_challenge_data, p,
               XQC_PATH_CHALLENGE_DATA_LEN);
        po->po_used_size += 1 + XQC_PATH_CHALLENGE_DATA_LEN;
        po->po_frame_types |= XQC_FRAME_BIT_PATH_CHALLENGE;
        TR_CHECK(tr_add_byte(po, sid, 0) == 0);
        pn = tr_send(&client, po);
        uint64_t max = server.conn->conn_send_queue->sndq_packets_used_max;
        if (id == TR_PATH_FULL) {
            server.conn->conn_send_queue->sndq_packets_used_max
                = server.conn->conn_send_queue->sndq_packets_used;
            TR_CHECK(!xqc_send_queue_can_write(server.conn->conn_send_queue));
        }
        TR_CHECK(tr_receive(&server) == XQC_OK);
        TR_CHECK(tr_response_count(&server) == (id == TR_PATH_NORMAL));
        TR_CHECK(server.conn->buffered_stream_frame_count == 1);
        received = xqc_find_stream_by_id(sid, server.conn->streams_hash);
        TR_CHECK(received != NULL);
        TR_CHECK(received->stream_data_in.merged_offset_end == 1);
        server.conn->conn_send_queue->sndq_packets_used_max = max;
        server.read_enabled = 1;
        xqc_engine_remove_wakeup_queue(server.base.engine, server.conn);
        xqc_engine_add_active_queue(server.base.engine, server.conn);
        tr_pump(&client, &server, 100);
        TR_CHECK(server.read_bytes == 1 && server.last_byte == 'x');
        TR_CHECK(server.conn->buffered_stream_frame_count == 0);
        TR_CHECK(client.conn->conn_initial_path->path_send_ctl
                     ->ctl_largest_acked[XQC_PNS_APP_DATA]
                 >= pn);
    } else if (id == TR_CONN_WINDOW) {
        /*
         * A reader that stops must not let its peer reach the node cap: the
         * window holds the peer to TR_WINDOW_BYTES of unread data, which
         * packet-sized frames store in fewer nodes than the cap. The second
         * round stalls again after reading has resized the window.
         */
        uint64_t sent = 0;
        for (int round = 1; round <= 2; round++) {
            uint64_t total = round * 4 * (uint64_t)TR_WINDOW_BYTES;
            server.read_enabled = 0;
            tr_send_until(&client, &server, stream, &sent, total, 1000);
            TR_CHECK(client.conn != NULL && server.conn != NULL);
            fprintf(
                stderr,
                "stall|round:%d|sent:%llu|unread:%llu|nodes:%llu|err:%d|\n",
                round, (unsigned long long)sent,
                (unsigned long long)(server.conn->conn_flow_ctl.fc_data_recved
                                     - server.conn->conn_flow_ctl.fc_data_read),
                (unsigned long long)server.conn->buffered_stream_frame_count,
                server.closing_error);
            TR_CHECK(client.closing_error == 0 && server.closing_error == 0);
            TR_CHECK(sent < total);
            TR_CHECK(server.conn->conn_flow_ctl.fc_data_recved
                         - server.conn->conn_flow_ctl.fc_data_read
                     <= TR_WINDOW_BYTES);
            server.read_enabled = 1;
            xqc_engine_remove_wakeup_queue(server.base.engine, server.conn);
            xqc_engine_add_active_queue(server.base.engine, server.conn);
            tr_send_until(&client, &server, stream, &sent, total, 10000);
            TR_CHECK(sent == total && server.read_bytes == total);
        }
    } else {
        int per_stream = id == TR_STREAM_DUPLICATE || id == TR_STREAM_NEW;
        int duplicate = id == TR_CONN_DUPLICATE || id == TR_STREAM_DUPLICATE;
        /* the fork keeps one node of a stream for a frame that extends the
         * prefix */
        count = per_stream ? XQC_MAX_STREAM_FRAME_BUFFERED_COUNT - 1 : 2;
        server.conn->conn_settings.max_buffered_stream_frames
            = per_stream ? count + 1 : count;
        for (uint64_t i = 0; i < count;) {
            po = xqc_write_new_packet(client.conn, XQC_PTYPE_SHORT_HEADER);
            TR_CHECK(po != NULL);
            for (int j = 0; j < XQC_MAX_STREAM_FRAME_IN_PO && i < count;
                 j++, i++)
            {
                TR_CHECK(tr_add_byte(po, sid, 2 * i + 1) == 0);
            }
            tr_send(&client, po);
            int fill_result = tr_receive(&server);
            if (fill_result != XQC_OK) {
                fprintf(stderr, "fill:%llu|ret:%d|conn_err:%llu|nodes:%llu|\n",
                        (unsigned long long)i, fill_result,
                        (unsigned long long)server.conn->conn_err,
                        (unsigned long long)
                            server.conn->buffered_stream_frame_count);
            }
            TR_CHECK(fill_result == XQC_OK);
            xqc_engine_remove_wakeup_queue(server.base.engine, server.conn);
            xqc_engine_add_active_queue(server.base.engine, server.conn);
            if (i % 63 == 0) {
                tr_pump(&client, &server, 2);
            }
        }
        tr_pump(&client, &server, 100);
        TR_CHECK(server.conn->buffered_stream_frame_count == count);
        received = xqc_find_stream_by_id(sid, server.conn->streams_hash);
        TR_CHECK(received != NULL);
        TR_CHECK(received->stream_data_in.buffered_frame_count == count);
        TR_CHECK(received->stream_data_in.merged_offset_end == 0);
        xqc_list_head_t *first = received->stream_data_in.frames_tailq.next;
        xqc_list_head_t *last = received->stream_data_in.frames_tailq.prev;
        po = xqc_write_new_packet(client.conn, XQC_PTYPE_SHORT_HEADER);
        TR_CHECK(po != NULL);
        /*
         * In the fork a stream at its cap still admits byte 0, which extends
         * the prefix, and a frame it refuses drops the packet unacknowledged
         * without a connection error.
         */
        TR_CHECK(tr_add_byte(po, sid,
                             duplicate    ? 1
                             : per_stream ? 2 * count + 1
                                          : 0)
                 == 0);
        pn = tr_send(&client, po);
        int result = tr_receive(&server);
        fprintf(stderr, "target|case:%d|ret:%d|conn_err:%llu|nodes:%llu|\n", id,
                result, (unsigned long long)server.conn->conn_err,
                (unsigned long long)server.conn->buffered_stream_frame_count);
        TR_CHECK(result == (duplicate || per_stream ? XQC_OK : -XQC_ELIMIT));
        TR_CHECK(server.conn->buffered_stream_frame_count == count);
        TR_CHECK(received->stream_data_in.buffered_frame_count == count);
        TR_CHECK(received->stream_data_in.frames_tailq.next == first);
        TR_CHECK(received->stream_data_in.frames_tailq.prev == last);
        TR_CHECK(received->stream_data_in.merged_offset_end == 0);
        TR_CHECK(XQC_CONN_ERR_CODE(server.conn->conn_err)
                 == (!duplicate && !per_stream ? TRA_INTERNAL_ERROR : 0));
        if (per_stream && !duplicate) {
            /* the refused packet stays unacknowledged, so the peer resends it */
            TR_CHECK(xqc_recv_record_largest(
                         &server.conn->conn_initial_path->path_pn_ctl
                              ->ctl_recv_record[XQC_PNS_APP_DATA])
                     < pn);
        }
        xqc_engine_remove_wakeup_queue(server.base.engine, server.conn);
        xqc_engine_add_active_queue(server.base.engine, server.conn);
        tr_pump(&client, &server, 100);
        if (duplicate) {
            TR_CHECK(client.conn != NULL && server.conn != NULL);
            TR_CHECK(client.conn->conn_initial_path->path_send_ctl
                         ->ctl_largest_acked[XQC_PNS_APP_DATA]
                     >= pn);
            /* 对端 RESET 释放缓存后，正常应用发送须恢复。 */
            po = xqc_write_new_packet(client.conn, XQC_PTYPE_SHORT_HEADER);
            TR_CHECK(po != NULL);
            ssize_t n = xqc_gen_reset_stream_frame(po, sid, 42, 2 * count);
            TR_CHECK(n > 0);
            po->po_used_size += n;
            tr_send(&client, po);
            TR_CHECK(tr_receive(&server) == XQC_OK);
            TR_CHECK(server.conn->buffered_stream_frame_count == 0);
            server.read_enabled = 1;
            stream = xqc_stream_create(client.base.engine, &client.base.cid,
                                       NULL, &client);
            TR_CHECK(stream != NULL);
            TR_CHECK(xqc_stream_send(stream, (unsigned char *)"h", 1, 0) == 1);
            tr_pump(&client, &server, 100);
            TR_CHECK(server.read_bytes == 1 && server.last_byte == 'h');
        } else if (!per_stream) {
            TR_CHECK(client.closing_error == TRA_INTERNAL_ERROR);
        }
    }
    rc = 0;
    printf("[transport-recv]|case:%d|result:pass|\n", id);
fail:
    xqc_complex_case_engine_release(&client.base);
    xqc_complex_case_engine_release(&server.base);
    return rc;
}

int
main(int argc, char **argv)
{
    if (argc != 3 || strcmp(argv[1], "-x") != 0) {
        return 2;
    }
    int id = atoi(argv[2]);
    if (id != TR_PATH_NORMAL && id != TR_PATH_FULL && id != TR_CONN_DUPLICATE
        && id != TR_CONN_NEW && id != TR_STREAM_DUPLICATE
        && id != TR_CONN_WINDOW && id != TR_STREAM_NEW)
    {
        return 2;
    }
    return tr_run(id);
}
