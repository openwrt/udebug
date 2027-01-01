#ifndef __UDEBUG_H
#define __UDEBUG_H

#include <libubox/udebug.h>
#include <libubus.h>
#ifndef UDEBUG_IMPL
#include <dlfcn.h>
#endif

struct udebug_ubus;
typedef void (*udebug_config_cb)(struct udebug_ubus *ctx, struct blob_attr *data, bool enabled);

struct udebug_ubus_ring {
	struct udebug_buf *buf;
	const struct udebug_buf_meta *meta;
	unsigned int size, default_size;
	unsigned int entries, default_entries;
};

struct udebug_ubus {
	struct ubus_context *ubus;
	struct uloop_timeout t;
	const char *service;
	struct ubus_subscriber sub;
	udebug_config_cb cb;
};

#ifdef UDEBUG_IMPL

void udebug_netlink_msg(struct udebug_buf *buf, uint16_t proto, const void *data, size_t len);

void udebug_ubus_init(struct udebug_ubus *ctx, struct ubus_context *ubus,
		      const char *service, udebug_config_cb cb);
void udebug_ubus_ring_init(struct udebug *ud, struct udebug_ubus_ring *ring);
void udebug_ubus_apply_config(struct udebug *ud, struct udebug_ubus_ring *rings, int n,
			      struct blob_attr *data, bool enabled);
void udebug_ubus_free(struct udebug_ubus *ctx);

#else

struct udebug_ops {
	void (*netlink_msg)(struct udebug_buf *buf, uint16_t proto, const void *data, size_t len);
	void (*ubus_init)(struct udebug_ubus *ctx, struct ubus_context *ubus,
			  const char *service, udebug_config_cb cb);
	void (*ubus_ring_init)(struct udebug *ud, struct udebug_ubus_ring *ring);
	void (*ubus_apply_config)(struct udebug *ud, struct udebug_ubus_ring *rings, int n,
				  struct blob_attr *data, bool enabled);
	void (*ubus_free)(struct udebug_ubus *ctx);
};

static inline struct udebug_ops *__udebug_ops(void)
{
	static struct udebug_ops ops;
	static bool tried;

	if (!tried) {
		void *h = dlopen("libudebug.so", RTLD_LAZY | RTLD_LOCAL);
		tried = true;
		if (h) {
			ops.netlink_msg = dlsym(h, "udebug_netlink_msg");
			ops.ubus_init = dlsym(h, "udebug_ubus_init");
			ops.ubus_ring_init = dlsym(h, "udebug_ubus_ring_init");
			ops.ubus_apply_config = dlsym(h, "udebug_ubus_apply_config");
			ops.ubus_free = dlsym(h, "udebug_ubus_free");
		}
	}
	return &ops;
}

static inline void udebug_netlink_msg(struct udebug_buf *buf, uint16_t proto, const void *data, size_t len)
{
	struct udebug_ops *ops = __udebug_ops();
	if (ops->netlink_msg)
		ops->netlink_msg(buf, proto, data, len);
}

static inline void udebug_ubus_init(struct udebug_ubus *ctx, struct ubus_context *ubus,
				    const char *service, udebug_config_cb cb)
{
	struct udebug_ops *ops = __udebug_ops();
	if (ops->ubus_init)
		ops->ubus_init(ctx, ubus, service, cb);
}

static inline void udebug_ubus_ring_init(struct udebug *ud, struct udebug_ubus_ring *ring)
{
	struct udebug_ops *ops = __udebug_ops();
	if (ops->ubus_ring_init)
		ops->ubus_ring_init(ud, ring);
}

static inline void udebug_ubus_apply_config(struct udebug *ud, struct udebug_ubus_ring *rings, int n,
					    struct blob_attr *data, bool enabled)
{
	struct udebug_ops *ops = __udebug_ops();
	if (ops->ubus_apply_config)
		ops->ubus_apply_config(ud, rings, n, data, enabled);
}

static inline void udebug_ubus_free(struct udebug_ubus *ctx)
{
	struct udebug_ops *ops = __udebug_ops();
	if (ops->ubus_free)
		ops->ubus_free(ctx);
}

#endif
#endif
