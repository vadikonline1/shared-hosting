/*
 * hpanel_body: a module of OpenLiteSpeed that makes it receive the whole body
 * of a request before it looks for what answers it.
 *
 * ModSecurity's own module asks for the same, but too late: when the body does
 * not come together with the headers (any larger form, any slower visitor),
 * OpenLiteSpeed starts PHP first and lets ModSecurity check the body after.
 * The visitor gets the 403, but the attack has already reached the site.
 *
 * It only sets that one flag, on sites with the web filter on. It uses no
 * library, so one file works on every distribution. See build.sh.
 *
 * Declarations below: the part of OpenLiteSpeed's include/ls.h it needs. The
 * places in the table of functions are the same from 1.7.19 to 1.9.6, and the
 * web server refuses a module with another signature.
 */
typedef struct { void *session; } param;                /* lsi_param_t, first field */
typedef struct { int index; int (*cb)(param *); short priority, flag; } hook;
typedef struct module {
    long long signature;
    int (*init)(struct module *);
    void *handler, *config;
    const char *about;
    hook *hooks;
    int reserved[34];
} module;

#define SIGNATURE       (0x4C53494D00000000LL + (1 << 16) + 2)   /* API 1.2 */
#define RCVD_REQ_HEADER 5
#define HOOK_NORMAL     10
#define HOOK_ENABLED    8
#define CONTENT_LENGTH  52
#define WAIT_FULL_BODY  55

extern __thread void *const *g_api;

static int headers(param *p)
{
    long (*length)(const void *) = (long (*)(const void *))g_api[CONTENT_LENGTH];
    int (*wait)(const void *) = (int (*)(const void *))g_api[WAIT_FULL_BODY];
    if (length(p->session) != 0)      /* negative: sent in chunks */
        wait(p->session);
    return 0;
}

static hook hooks[] = {
    { RCVD_REQ_HEADER, headers, HOOK_NORMAL, HOOK_ENABLED },
    { 0, 0, 0, 0 }
};

static int init(module *m) { (void)m; return 0; }

__attribute__((visibility("default")))
module hpanel_body = { SIGNATURE, init, 0, 0, "hpanel", hooks, { 0 } };
