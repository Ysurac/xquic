/* Copyright (c) 2026, mp0rta */
#ifndef XQC_TEST_BBR3_OPTIONS_H
#define XQC_TEST_BBR3_OPTIONS_H

#include <string.h>
#include <xquic/xquic.h>

#ifdef XQC_ENABLE_BBR3
/* Independent exits and additional options on top of both exits. */
static uint32_t
test_bbr3_options(const char *name)
{
    if (strcmp(name, "bbr3-startup") == 0) {
        return XQC_BBR3_FLAG_DELAY_STARTUP;
    }
    if (strcmp(name, "bbr3-rapid") == 0) {
        return XQC_BBR3_FLAG_RAPID;
    }
    if (strcmp(name, "bbr3-up") == 0) {
        return XQC_BBR3_FLAG_DELAY_UP;
    }
    static const struct {
        const char *name;
        uint32_t flags;
    } experiments[] = {
        {"bbr3-delay", 0},
        {"bbr3-delay-rapid", XQC_BBR3_FLAG_RAPID},
        {"bbr3-hystart", XQC_BBR3_FLAG_HYSTART},
        {"bbr3-feedback", XQC_BBR3_FLAG_FEEDBACK},
        {"bbr3-resume", XQC_BBR3_FLAG_PTO_SEED},
        {"bbr3-ranges", XQC_BBR3_FLAG_RANGES},
        {"bbr3-all", XQC_BBR3_FLAG_HYSTART | XQC_BBR3_FLAG_FEEDBACK |
                     XQC_BBR3_FLAG_PTO_SEED | XQC_BBR3_FLAG_RANGES}
    };
    for (size_t i = 0; i < sizeof(experiments) / sizeof(experiments[0]); i++) {
        if (strcmp(name, experiments[i].name) == 0) {
            return XQC_BBR3_FLAG_DELAY_EXIT | experiments[i].flags;
        }
    }
    return 0;
}
#endif
#endif
