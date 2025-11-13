#if __TARGET_TOFINO__ == 3
#include <t3na.p4>
#elif __TARGET_TOFINO__ == 2
#include <t2na.p4>
#else
#include <tna.p4>
#endif

/* -*- P4_16 -*- */
// Simple L3 gateway ingress: ARP reply, IPv4 LPM, neighbor MAC resolution,
// ARP request on miss, punt ARP replies & LPM misses to CPU (single target include simplified).

#include "header.p4"
#include "parser.p4"

control SwitchIngress(
        inout header_t hdr,
        inout metadata_t ig_md,
        in ingress_intrinsic_metadata_t ig_intr_md,
        in ingress_intrinsic_metadata_from_parser_t ig_prsr_md,
        inout ingress_intrinsic_metadata_for_deparser_t ig_dprsr_md,
        inout ingress_intrinsic_metadata_for_tm_t ig_tm_md) {
        // Drop packet
        action ai_drop() { ig_dprsr_md.drop_ctl = 0x1; }

        // ARP reply for configured gateway IPs
        action ai_arp_reply(mac_addr_t if_mac, ipv4_addr_t if_ip) {
            hdr.ethernet.dst_mac = hdr.ethernet.src_mac;
            hdr.ethernet.src_mac = if_mac;
            hdr.ethernet.ether_type = ETHERTYPE_ARP;
            hdr.arp.opcode     = 16w2; // Reply
            hdr.arp.target_mac = hdr.arp.sender_mac;
            hdr.arp.target_ip  = hdr.arp.sender_ip;
            hdr.arp.sender_mac = if_mac;
            hdr.arp.sender_ip  = if_ip;
            ig_tm_md.ucast_egress_port = ig_intr_md.ingress_port;
        }

        table t_arp_reply {
            key = {
                hdr.arp.target_ip: exact;
            }
            actions = {
                ai_arp_reply;
                ai_drop;
            }
            size = 512;
            default_action = ai_drop;
        }

        // Punt ARP reply to CPU for neighbor learning
        action ai_arp_punt_cpu() {
            hdr.upload.setValid();
            hdr.upload.arp_mac = hdr.arp.sender_mac;
            hdr.upload.src_ip  = hdr.arp.sender_ip;
            hdr.upload.dst_ip  = hdr.arp.target_ip;
            hdr.ethernet.ether_type = ETHERTYPE_UPLOAD;
            hdr.arp.setInvalid();
            ig_tm_md.ucast_egress_port = 64;
            ig_tm_md.bypass_egress = 1;
        }

        // Route lookup populates egress port + interface MAC/IP
        action ai_route(portid_t eport, mac_addr_t if_mac, ipv4_addr_t if_ip) {
            ig_tm_md.ucast_egress_port = eport;
            ig_md.port_mac = if_mac;
            ig_md.port_ip  = if_ip;
        }

        table t_ipv4_lpm {
        table t_ipv4_lpm {
            key = {
                hdr.ipv4.dst_ip: lpm;
                hdr.ipv4.dst_ip: lpm;
            }
            actions = {
                ai_route;
                ai_route;
                ai_drop;
            }
            size = 1024;
            default_action = ai_drop;
        }

        // Neighbor hit: set L2 dst and gateway src MAC
        action ai_l2_rewrite(mac_addr_t nh_mac) {
            hdr.ethernet.dst_mac = nh_mac;
            hdr.ethernet.src_mac = ig_md.port_mac;
        }

        // Neighbor miss: generate ARP request
        action ai_gen_arp_request_auto() {
            hdr.ethernet.dst_mac = 48w0xFFFFFFFFFFFF;
            hdr.ethernet.src_mac = ig_md.port_mac;
            hdr.ethernet.ether_type = ETHERTYPE_ARP;
            hdr.arp.setValid();
            hdr.arp.hw_type        = 16w1;
            hdr.arp.proto_type     = ETHERTYPE_IPV4;
            hdr.arp.hw_addr_len    = 8w6;
            hdr.arp.proto_addr_len = 8w4;
            hdr.arp.opcode         = 16w1; // Request
            hdr.arp.sender_mac     = ig_md.port_mac;
            hdr.arp.sender_ip      = ig_md.port_ip;
            hdr.arp.target_mac     = 48w0x000000000000;
            hdr.arp.target_ip      = hdr.ipv4.dst_ip;
            hdr.tcp.setInvalid();
            hdr.udp.setInvalid();
            hdr.icmp.setInvalid();
            hdr.ipv4.setInvalid();
        }

        table t_neighbor {
            key = {
                hdr.ipv4.dst_ip: exact;
            }
            actions = {
                ai_l2_rewrite;
                ai_gen_arp_request_auto;
            }
            size = 2048;
            default_action = ai_gen_arp_request_auto;
        }

        // Route miss: punt summary to CPU
        action ai_ipv4_miss_punt_cpu() {
            hdr.upload.setValid();
            hdr.upload.src_ip = hdr.ipv4.src_ip;
            hdr.upload.dst_ip = hdr.ipv4.dst_ip;
            hdr.upload.arp_mac = 48w0x000000000000; // unused field
            hdr.ethernet.ether_type = ETHERTYPE_UPLOAD;
            hdr.tcp.setInvalid();
            hdr.udp.setInvalid();
            hdr.icmp.setInvalid();
            hdr.ipv4.setInvalid();
            ig_tm_md.ucast_egress_port = 64;
            ig_tm_md.bypass_egress = 1;
        }

        apply {
            if (hdr.arp.isValid()) {
                if (hdr.arp.opcode == 16w1) {
                    t_arp_reply.apply();
                } else if (hdr.arp.opcode == 16w2) {
                    ai_arp_punt_cpu();
                }
                return;
            }
            if (hdr.ipv4.isValid()) {
                if (t_ipv4_lpm.apply().hit) {
                    t_neighbor.apply();
                } else {
                    ai_ipv4_miss_punt_cpu();
                }
                return;
            }
            ai_drop();
        }
}

control SwitchEgress(
    inout header_t hdr,
    inout egress_metadata_t eg_md,
    in egress_intrinsic_metadata_t eg_intr_md,
    in egress_intrinsic_metadata_from_parser_t eg_intr_prsr_md,
    inout egress_intrinsic_metadata_for_deparser_t eg_intr_dprsr_md,
    inout egress_intrinsic_metadata_for_output_port_t eg_intr_oport_md) {
    apply { }
}

Pipeline(SwitchIngressParser(),
         SwitchIngress(),
         SwitchIngressDeparser(),
         SwitchEgressParser(),
         SwitchEgress(),
         SwitchEgressDeparser()) pipe;

Switch(pipe) main;
