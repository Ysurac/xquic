"""Read namespace counters saved by bbr_compare."""
import re


def counters(file):
    data = file.read_text()
    result = {}
    for dev, size, packets, drops in re.findall(
            r'qdisc netem .*? dev ([cs][12]) .*?\n Sent (\d+) bytes (\d+) pkt \(dropped (\d+)', data):
        result[dev+'bytes'] = int(size)
        result[dev+'packets'] = int(packets)
        result[dev+'drops'] = int(drops)
    udp = re.findall(r'^Udp: (\d+ .*)$', data, re.M)
    if len(result) != 12 or len(udp) != 2:
        raise ValueError(file)
    for side, line in zip('cs', udp):
        fields = line.split()
        result[side+'RcvbufErrors'] = int(fields[4])
        result[side+'SndbufErrors'] = int(fields[5])
    return result
