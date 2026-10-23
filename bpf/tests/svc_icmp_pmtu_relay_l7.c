// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
/* Copyright Authors of Cilium */

/* Datapath test for the L7/Ingress branch of the service ICMP PMTU relay.
 *
 * An ICMPv4 "fragmentation needed" addressed to an L7 (Envoy) service VIP is
 * flooded to every node in cilium_node_map_v2 with the outer destination
 * rewritten to each node's IP; the node the error landed on (fib_lookup
 * NOT_FWDED for its own IP) has the original delivered to its local host stack
 * instead. This test drives handle_icmp_svc_pmtu_v4() with a mocked fib_lookup
 * and a node map holding one remote node (SUCCESS -> clone_redirect, deduped)
 * and one local node (NOT_FWDED -> local delivery), and asserts that:
 *   - the helper returns CTX_ACT_OK (a local node exists);
 *   - the outer destination ends up rewritten to the local node IP;
 *   - the embedded packet is left untouched (the L7 flood never rewrites it).
 *
 * clone_redirect() is a raw helper and cannot run under BPF_PROG_RUN; the
 * remote node still drives that branch but its delivery is not asserted.
 */

#include <bpf/ctx/skb.h>
#include <bpf/api.h>
#include "svc_icmp_pmtu_relay_common.h"

#define ENABLE_IPV4 1
/* The agent defines this where the kernel supports the flood. */
#define ENABLE_SVC_ICMP_PMTU_FLOOD 1
#include <bpf/config/global.h>

/* The relay does not select a backend on the L7 path, so use the unit-test
 * "first slot" selection to avoid needing the maglev maps. */
#define LB_DEFAULT_ALG LB_SELECTION_FIRST

/* Mock the fib lookup used by the flood (the real one cannot run here). */
#define fib_lookup	mock_fib_lookup

#include "nodeport_defaults.h"

#define LOCAL_NODE_IP	v4_node_one	/* this node */
#define REMOTE_NODE_IP	v4_node_two	/* other node */
#define DEAD_NODE_IP	v4_node_three	/* unreachable */
#define PROXY_PORT	11310
#define REVNAT		1
#define PMTU_LOCAL_NODE_ID	1
#define PMTU_REMOTE_NODE_ID	2
#define PMTU_DEAD_NODE_ID	3

static long mock_fib_lookup(__maybe_unused void *ctx, struct bpf_fib_lookup *params,
			    __maybe_unused int plen, __maybe_unused __u32 flags)
{
	params->ifindex = 1;

	/* Neither this node's own IP nor a blackholed route is forwarded; only
	 * the former is a host endpoint. */
	if (params->ipv4_dst == LOCAL_NODE_IP || params->ipv4_dst == DEAD_NODE_IP)
		return BPF_FIB_LKUP_RET_NOT_FWDED;

	/* Any other (remote) node resolves successfully. */
	memset(params->smac, 0, ETH_ALEN);
	memset(params->dmac, 0, ETH_ALEN);
	return BPF_FIB_LKUP_RET_SUCCESS;
}

#include <lib/dbg.h>
#include <lib/eps.h>
#include <lib/pmtud.h>
#include "lib/lb.h"
#include "lib/node.h"
#include "lib/endpoint.h"
#include "scapy.h"

ASSIGN_CONFIG(bool, enable_l7_lb, true)

/* packets defined in ./scapy/svc_icmp_pmtu_relay_pkt_defs.py */
const __u8 svc_icmp_pmtu_relay_l7_v4[] = {
	SCAPY_BUF_BYTES(svc_icmp_pmtu_relay_l7_v4)
};

const __u8 svc_icmp_pmtu_relay_l7_v4_local[] = {
	SCAPY_BUF_BYTES(svc_icmp_pmtu_relay_l7_v4_local)
};

PKTGEN("tc", "svc_icmp_pmtu_relay_l7_v4")
int svc_icmp_pmtu_relay_l7_v4_pktgen(struct __ctx_buff *ctx)
{
	struct pktgen builder;

	pktgen__init(&builder, ctx);
	if (!scapy_push_data(&builder, svc_icmp_pmtu_relay_l7_v4,
			     sizeof(svc_icmp_pmtu_relay_l7_v4)))
		return TEST_ERROR;
	pktgen__finish(&builder);
	return 0;
}

SETUP("tc", "svc_icmp_pmtu_relay_l7_v4")
int svc_icmp_pmtu_relay_l7_v4_setup(struct __ctx_buff *ctx)
{
	void *data, *data_end;
	struct iphdr *ip4;
	int ret;

	/* L7 service (Envoy) at VIP:443. */
	lb_v4_add_l7_service(v4_svc_one, tcp_svc_two, IPPROTO_TCP, REVNAT, PROXY_PORT);

	/* One remote node (flood clones to it), one local node (original is
	 * delivered locally) and one unreachable node, which must be neither. */
	node_v4_add_entry(REMOTE_NODE_IP, PMTU_REMOTE_NODE_ID, 0);
	node_v4_add_entry(LOCAL_NODE_IP, PMTU_LOCAL_NODE_ID, 0);
	node_v4_add_entry(DEAD_NODE_IP, PMTU_DEAD_NODE_ID, 0);
	endpoint_v4_add_entry(LOCAL_NODE_IP, 0, 0, ENDPOINT_F_HOST, 0, 0,
			      (__u8 *)mac_one, (__u8 *)mac_one);

	data = (void *)(long)ctx->data;
	data_end = (void *)(long)ctx->data_end;
	ip4 = data + sizeof(struct ethhdr);
	if ((void *)ip4 + sizeof(*ip4) > data_end)
		return TEST_ERROR;

	ret = handle_icmp_svc_pmtu_v4(ctx, ip4, ETH_HLEN + ipv4_hdrlen(ip4));
	/* A local node exists, so the helper delivers the original locally. */
	if (ret != CTX_ACT_OK)
		return TEST_ERROR;

	return TEST_PASS;
}

CHECK("tc", "svc_icmp_pmtu_relay_l7_v4")
int svc_icmp_pmtu_relay_l7_v4_check(const struct __ctx_buff *ctx)
{
	void *data = (void *)(long)ctx->data;
	void *data_end = (void *)(long)ctx->data_end;
	__u32 *status_code = data;

	test_init();

	if (data + sizeof(*status_code) > data_end)
		test_fatal("status code out of bounds");
	if (*status_code != TEST_PASS)
		test_fatal("SETUP failed with status code: %d", *status_code);

	/* The original is delivered locally with only the outer destination
	 * rewritten to the local node IP (IP checksum kept valid); the L7 flood
	 * never touches the embedded packet or the outer ICMP checksum. */
	ASSERT_CTX_BUF_OFF("svc_icmp_pmtu_relay_l7_v4_local", "Ether", ctx,
			   sizeof(__u32), svc_icmp_pmtu_relay_l7_v4_local,
			   sizeof(svc_icmp_pmtu_relay_l7_v4_local));

	test_finish();
}

BPF_LICENSE("Dual BSD/GPL");
