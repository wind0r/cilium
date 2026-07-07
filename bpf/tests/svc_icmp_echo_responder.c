// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/* Copyright Authors of Cilium */

/* Datapath test for the service VIP ICMP echo responder.
 *
 * The responder is split in two: svc_icmp_echo_is_target_v{4,6}() is a
 * reads-only probe (run inline in nodeport_lb4/lb6) and
 * svc_icmp_echo_send_reply_v{4,6}() does the packet writes (run in the
 * CILIUM_CALL_IPV{4,6}_SVC_ICMP_ECHO tail-call). Each test runs both in
 * sequence on an echo-request to a service VIP and compares the result with
 * the expected echo-reply: L2/L3 addresses swapped, echo type flipped, code,
 * id, seq and payload preserved, checksums valid. The negative tests assert
 * that an echo to a non-VIP address is not a target and stays untouched.
 */

#include <bpf/ctx/skb.h>
#include <bpf/api.h>
#include "common.h"
#include "pktgen.h"
#include "scapy.h"

#define ENABLE_IPV4 1
#define ENABLE_NODEPORT 1
#include <bpf/config/global.h>

/* The responder does not select a backend, so use "first slot" selection to
 * avoid needing the maglev maps. */
#define LB_SELECTION	LB_SELECTION_FIRST

#include "nodeport_defaults.h"

#include <lib/dbg.h>
#include <lib/eps.h>
#include <lib/svc_echo.h>
#include "lib/lb.h"

#define REVNAT	1

/* packets defined in ./scapy/svc_icmp_echo_pkt_defs.py */
const __u8 svc_echo4_req[] = { SCAPY_BUF_BYTES(svc_echo4_req) };
const __u8 svc_echo4_reply[] = { SCAPY_BUF_BYTES(svc_echo4_reply) };
const __u8 svc_echo4_req_no_vip[] = { SCAPY_BUF_BYTES(svc_echo4_req_no_vip) };
const __u8 svc_echo6_req[] = { SCAPY_BUF_BYTES(svc_echo6_req) };
const __u8 svc_echo6_reply[] = { SCAPY_BUF_BYTES(svc_echo6_reply) };
const __u8 svc_echo6_req_no_vip[] = { SCAPY_BUF_BYTES(svc_echo6_req_no_vip) };

static __always_inline int
build_packet(struct __ctx_buff *ctx, const __u8 *buf, int len)
{
	struct pktgen builder;

	pktgen__init(&builder, ctx);
	if (!scapy_push_data(&builder, buf, len))
		return TEST_ERROR;
	pktgen__finish(&builder);

	return 0;
}

static __always_inline int svc_echo4_probe(struct __ctx_buff *ctx)
{
	void *data, *data_end;
	struct iphdr *ip4;

	lb_v4_add_service(v4_svc_one, LB_SVC_WILDCARD_DPORT,
			  LB_SVC_WILDCARD_PROTO, 1, REVNAT);

	if (!revalidate_data(ctx, &data, &data_end, &ip4))
		return DROP_INVALID;

	return svc_icmp_echo_is_target_v4(ctx, ip4, ETH_HLEN + ipv4_hdrlen(ip4));
}

static __always_inline int svc_echo6_probe(struct __ctx_buff *ctx)
{
	void *data, *data_end;
	struct ipv6hdr *ip6;
	__u8 nexthdr;
	int hdrlen;

	lb_v6_add_service((const union v6addr *)v6_svc_one, LB_SVC_WILDCARD_DPORT,
			  LB_SVC_WILDCARD_PROTO, 1, REVNAT);

	if (!revalidate_data(ctx, &data, &data_end, &ip6))
		return DROP_INVALID;

	nexthdr = ip6->nexthdr;
	hdrlen = ipv6_hdrlen(ctx, &nexthdr);
	if (hdrlen < 0)
		return hdrlen;

	return svc_icmp_echo_is_target_v6(ctx, ip6, ETH_HLEN + hdrlen);
}

/* An echo-request to a service VIP is answered with an echo-reply. */
PKTGEN("tc", "svc_icmp_echo_vip4")
int svc_icmp_echo_vip4_pktgen(struct __ctx_buff *ctx)
{
	return build_packet(ctx, svc_echo4_req, sizeof(svc_echo4_req));
}

SETUP("tc", "svc_icmp_echo_vip4")
int svc_icmp_echo_vip4_setup(struct __ctx_buff *ctx)
{
	if (svc_echo4_probe(ctx) != 1)
		return TEST_ERROR;
	if (svc_icmp_echo_send_reply_v4(ctx) != CTX_ACT_REDIRECT)
		return TEST_ERROR;

	return TEST_PASS;
}

CHECK("tc", "svc_icmp_echo_vip4")
int svc_icmp_echo_vip4_check(const struct __ctx_buff *ctx)
{
	void *data, *data_end;
	__u32 *status_code;

	test_init();

	data = ctx_data(ctx);
	data_end = ctx_data_end(ctx);
	if (data + sizeof(__u32) > data_end)
		test_fatal("status code out of bounds");
	status_code = data;
	assert(*status_code == TEST_PASS);

	ASSERT_CTX_BUF_OFF("svc_echo4_reply", "Ether", ctx, sizeof(__u32),
			   svc_echo4_reply, sizeof(svc_echo4_reply));

	test_finish();
}

/* An echo-request to a non-service address is not a target and is left
 * untouched. */
PKTGEN("tc", "svc_icmp_echo_no_vip4")
int svc_icmp_echo_no_vip4_pktgen(struct __ctx_buff *ctx)
{
	return build_packet(ctx, svc_echo4_req_no_vip, sizeof(svc_echo4_req_no_vip));
}

SETUP("tc", "svc_icmp_echo_no_vip4")
int svc_icmp_echo_no_vip4_setup(struct __ctx_buff *ctx)
{
	if (svc_echo4_probe(ctx) != 0)
		return TEST_ERROR;

	return TEST_PASS;
}

CHECK("tc", "svc_icmp_echo_no_vip4")
int svc_icmp_echo_no_vip4_check(const struct __ctx_buff *ctx)
{
	void *data, *data_end;
	__u32 *status_code;

	test_init();

	data = ctx_data(ctx);
	data_end = ctx_data_end(ctx);
	if (data + sizeof(__u32) > data_end)
		test_fatal("status code out of bounds");
	status_code = data;
	assert(*status_code == TEST_PASS);

	ASSERT_CTX_BUF_OFF("svc_echo4_req_no_vip", "Ether", ctx, sizeof(__u32),
			   svc_echo4_req_no_vip, sizeof(svc_echo4_req_no_vip));

	test_finish();
}

PKTGEN("tc", "svc_icmp_echo_vip6")
int svc_icmp_echo_vip6_pktgen(struct __ctx_buff *ctx)
{
	return build_packet(ctx, svc_echo6_req, sizeof(svc_echo6_req));
}

SETUP("tc", "svc_icmp_echo_vip6")
int svc_icmp_echo_vip6_setup(struct __ctx_buff *ctx)
{
	if (svc_echo6_probe(ctx) != 1)
		return TEST_ERROR;
	if (svc_icmp_echo_send_reply_v6(ctx) != CTX_ACT_REDIRECT)
		return TEST_ERROR;

	return TEST_PASS;
}

CHECK("tc", "svc_icmp_echo_vip6")
int svc_icmp_echo_vip6_check(const struct __ctx_buff *ctx)
{
	void *data, *data_end;
	__u32 *status_code;

	test_init();

	data = ctx_data(ctx);
	data_end = ctx_data_end(ctx);
	if (data + sizeof(__u32) > data_end)
		test_fatal("status code out of bounds");
	status_code = data;
	assert(*status_code == TEST_PASS);

	ASSERT_CTX_BUF_OFF("svc_echo6_reply", "Ether", ctx, sizeof(__u32),
			   svc_echo6_reply, sizeof(svc_echo6_reply));

	test_finish();
}

PKTGEN("tc", "svc_icmp_echo_no_vip6")
int svc_icmp_echo_no_vip6_pktgen(struct __ctx_buff *ctx)
{
	return build_packet(ctx, svc_echo6_req_no_vip, sizeof(svc_echo6_req_no_vip));
}

SETUP("tc", "svc_icmp_echo_no_vip6")
int svc_icmp_echo_no_vip6_setup(struct __ctx_buff *ctx)
{
	if (svc_echo6_probe(ctx) != 0)
		return TEST_ERROR;

	return TEST_PASS;
}

CHECK("tc", "svc_icmp_echo_no_vip6")
int svc_icmp_echo_no_vip6_check(const struct __ctx_buff *ctx)
{
	void *data, *data_end;
	__u32 *status_code;

	test_init();

	data = ctx_data(ctx);
	data_end = ctx_data_end(ctx);
	if (data + sizeof(__u32) > data_end)
		test_fatal("status code out of bounds");
	status_code = data;
	assert(*status_code == TEST_PASS);

	ASSERT_CTX_BUF_OFF("svc_echo6_req_no_vip", "Ether", ctx, sizeof(__u32),
			   svc_echo6_req_no_vip, sizeof(svc_echo6_req_no_vip));

	test_finish();
}

BPF_LICENSE("Dual BSD/GPL");
