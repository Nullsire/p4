#ifndef _SWITCH_CONFIG_H
#define _SWITCH_CONFIG_H

#if __TOFINO_MODE__ == 0
const switch_port_t PORT_LIST[] = {
        {"9/0"}, {"9/1"}, {"9/2"}, {"9/3"}
};

// ARP reply entries: gateway IP -> interface MAC/IP
typedef struct {
    const char *target_ip;
    const char *if_mac;
    const char *if_ip;
} arp_reply_entry_t;

static const arp_reply_entry_t ARP_REPLY_LIST[] = {
    {"192.168.1.1", "8C:1F:64:69:1F:01", "192.168.1.1"},
    {"192.168.2.1", "8C:1F:64:69:1F:02", "192.168.2.1"},
};

// IPv4 LPM routes: subnet prefix -> egress front-panel port + interface MAC/IP
typedef struct {
    const char *prefix;
    uint16_t     length;
    const char *fp_port;
    const char *if_mac;
    const char *if_ip;
} ipv4_route_entry_t;

static const ipv4_route_entry_t IPV4_ROUTE_LIST[] = {
    {"192.168.1.0", 24, "9/0", "8C:1F:64:69:1F:01", "192.168.1.1"},
    {"192.168.2.0", 24, "9/1", "8C:1F:64:69:1F:02", "192.168.2.1"},
};

// Optional pre-populated neighbor cache: host IP -> host MAC
typedef struct {
    const char *dst_ip;
    const char *nh_mac;
} neighbor_entry_t;
static const neighbor_entry_t NEIGHBOR_LIST[] = {
    {"192.168.1.2", "02:00:00:02:00:01"},
    {"192.168.2.2", "02:00:00:02:00:02"},
};


#else
const switch_port_t  PORT_LIST[] = {
    {"1/0"}, {"2/0"}, {"3/0"}, 
    {"4/0"}, {"5/0"}, {"6/0"}, // {"7/0"}, {"8/0"}, // pipe of mode
};

#endif

#endif