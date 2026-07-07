# Copyright Authors of Cilium
# SPDX-License-Identifier: Apache-2.0

from scapy.all import *

from pkt_defs_common import *

## Service VIP ICMP echo responder (svc_icmp_echo_responder.c)

svc_echo_id = 0x1234
svc_echo_seq = 1
svc_echo_payload = bytes(range(16))

svc_echo4_req = (
    Ether(src=mac_one, dst=mac_two) /
    IP(src=v4_ext_one, dst=v4_svc_one) /
    ICMP(type="echo-request", id=svc_echo_id, seq=svc_echo_seq) /
    Raw(svc_echo_payload)
)

svc_echo4_reply = (
    Ether(src=mac_two, dst=mac_one) /
    IP(src=v4_svc_one, dst=v4_ext_one) /
    ICMP(type="echo-reply", id=svc_echo_id, seq=svc_echo_seq) /
    Raw(svc_echo_payload)
)

svc_echo4_req_no_vip = (
    Ether(src=mac_one, dst=mac_two) /
    IP(src=v4_ext_one, dst=v4_svc_two) /
    ICMP(type="echo-request", id=svc_echo_id, seq=svc_echo_seq) /
    Raw(svc_echo_payload)
)

svc_echo6_req = (
    Ether(src=mac_one, dst=mac_two) /
    IPv6(src=v6_ext_node_one, dst=v6_svc_one) /
    ICMPv6EchoRequest(id=svc_echo_id, seq=svc_echo_seq, data=svc_echo_payload)
)

svc_echo6_reply = (
    Ether(src=mac_two, dst=mac_one) /
    IPv6(src=v6_svc_one, dst=v6_ext_node_one) /
    ICMPv6EchoReply(id=svc_echo_id, seq=svc_echo_seq, data=svc_echo_payload)
)

svc_echo6_req_no_vip = (
    Ether(src=mac_one, dst=mac_two) /
    IPv6(src=v6_ext_node_one, dst=v6_pod_one) /
    ICMPv6EchoRequest(id=svc_echo_id, seq=svc_echo_seq, data=svc_echo_payload)
)
