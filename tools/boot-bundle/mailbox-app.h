/* Private pipe ABI between mailbox PID 1 and its admitted app. */
#ifndef TM_MAILBOX_APP_H
#define TM_MAILBOX_APP_H

#include <stdint.h>

/* app_run is a plain program: its stdin is the body alone, it has no fd 3, and
   it neither acknowledges nor replies. */
enum { app_call = 1, app_cast = 2, app_run = 25 };
enum { app_reply_fd = 3, app_ack = 1, max_app_body = 65495 };
enum {
    app_peer_request_fd = 4, app_peer_response_fd = 5,
    peer_address_bytes = 24, max_peer_body = max_app_body - peer_address_bytes,
};
/* The same effect pipes also carry task-reference queries and event proposals. */
enum {
    app_task_ref_request = 15, app_task_ref = 16,
    app_domain_event = 17, app_domain_result = 18,
    task_ref_len = 32, max_domain_data = 2000, max_domain_schema = 255, max_domain_events = 8,
};

/* One model turn: the app sends its loopback HTTP request; the host streams
   the response back as data pieces and one end status (0 complete, 1 refused,
   2 failed) on the same pipes. */
enum { app_model_request = 19, app_model_data = 20, app_model_end = 21 };

static inline uint32_t load_be32(const unsigned char *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | p[3];
}

static inline void store_be32(unsigned char *p, uint32_t value)
{
    p[0] = (unsigned char)(value >> 24);
    p[1] = (unsigned char)(value >> 16);
    p[2] = (unsigned char)(value >> 8);
    p[3] = (unsigned char)value;
}

#endif
