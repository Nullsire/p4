#include <stdio.h>
#include "headers.h"
#include "switch_config.h"
#include <stdlib.h>
#include <bf_rt/bf_rt_table.h>
#include <bf_rt/bf_rt_table.h>
static void port_setup(const bf_rt_target_t *dev_tgt,
                       const switch_port_t *port_list,
                       const uint8_t port_count)
{
    bf_status_t bf_status;

    // Add and enable ports
    for (unsigned int idx = 0; idx < port_count; idx++)
    {
        bf_pal_front_port_handle_t port_hdl;
        bf_status = bf_pm_port_str_to_hdl_get(dev_tgt->dev_id,
                                              port_list[idx].fp_port,
                                              &port_hdl);
        assert(bf_status == BF_SUCCESS);
        bf_status = bf_pm_port_add(dev_tgt->dev_id, &port_hdl,
                                   BF_SPEED_10G, BF_FEC_TYP_NONE);
        assert(bf_status == BF_SUCCESS);
        bf_status = bf_pm_port_enable(dev_tgt->dev_id, &port_hdl);
        assert(bf_status == BF_SUCCESS);
        printf("Port %s is enabled successfully!\n", port_list[idx].fp_port);
    }
}

static void switchd_setup(bf_switchd_context_t *switchd_ctx, const char *prog)
{
    char conf_file[256];
    char bf_sysfs_fname[128] = "/sys/class/bf/bf0/device";
    FILE *fd;

    switchd_ctx->install_dir = strdup(getenv("SDE_INSTALL"));
    sprintf(conf_file, "%s%s%s%s",
            getenv("SDE_INSTALL"), "/share/p4/targets/tofino/", prog, ".conf");
    switchd_ctx->conf_file = conf_file;
    switchd_ctx->running_in_background = 1;
    switchd_ctx->dev_sts_thread = 1;
    switchd_ctx->dev_sts_port = 7777; // 9090?

    //    switchd_ctx->kernel_pkt = true;
    // Determine if kernel mode packet driver is loaded
    strncat(bf_sysfs_fname, "/dev_add",
            sizeof(bf_sysfs_fname) - 1 - strlen(bf_sysfs_fname));
    printf("bf_sysfs_fname %s\n", bf_sysfs_fname);
    fd = fopen(bf_sysfs_fname, "r");
    if (fd != 0)
    {
        // override previous parsing if bf_kpkt KLM was loaded
        printf("kernel mode packet driver present, forcing kpkt option!\n");
        switchd_ctx->kernel_pkt = 1;
        fclose(fd);
    }

    assert(bf_switchd_lib_init(switchd_ctx) == BF_SUCCESS);
    printf("\nbf_switchd is initialized correctly!\n");
}

static void bfrt_setup(const bf_rt_target_t *dev_tgt,
                       const bf_rt_info_hdl **bfrt_info,
                       const char *prog,
                       bf_rt_session_hdl **session)
{

    bf_status_t bf_status;

    // Get bfrtInfo object from dev_id and p4 program name
    bf_status = bf_rt_info_get(dev_tgt->dev_id, prog, bfrt_info);
    assert(bf_status == BF_SUCCESS);
    // Create a session object
    bf_status = bf_rt_session_create(session);
    assert(bf_status == BF_SUCCESS);
    printf("bfrt_info is got and session is created correctly!\n");
    //	return bf_status;
}

void print_upload_h(upload_h *upload)
{
    printf("upload_h:\n");
    // printf("type: %d\n", upload->type);
    uint32_t src_ip = ntohl(upload->src_ip);
    uint32_t dst_ip = ntohl(upload->dst_ip);
    printf("mac: %02x:%02x:%02x:%02x:%02x:%02x\n", upload->mac.addr[0], upload->mac.addr[1], upload->mac.addr[2], upload->mac.addr[3], upload->mac.addr[4], upload->mac.addr[5]);
    printf("src_ip: %d.%d.%d.%d\n", (src_ip >> 24) & 0xFF, (src_ip >> 16) & 0xFF, (src_ip >> 8) & 0xFF, src_ip & 0xFF);
    printf("dst_ip: %d.%d.%d.%d\n", (dst_ip >> 24) & 0xFF, (dst_ip >> 16) & 0xFF, (dst_ip >> 8) & 0xFF, dst_ip & 0xFF);
}

// Program or update neighbor entry: dst_ip -> nh_mac
static void program_neighbor_dynamic(const bf_rt_info_hdl *bfrt_info,
                                     bf_rt_session_hdl *session,
                                     const bf_rt_target_t *dev_tgt,
                                     uint32_t host_ip_be, // network order
                                     const uint8_t mac_bytes[6])
{
    static int initialized = 0;
    static bf_rt_table_hdl *nbr_table = NULL;
    static bf_rt_id_t kid_dst_ip = 0;
    static bf_rt_id_t aid_ai_l2_rewrite = 0;
    static bf_rt_id_t did_nh_mac = 0;
    static bf_rt_table_key_hdl *key = NULL;
    static bf_rt_table_data_hdl *data = NULL;

    bf_status_t bf_status;

    if (!initialized) {
        bf_status = bf_rt_table_from_name_get(bfrt_info, "SwitchIngress.t_neighbor", &nbr_table);
        if (bf_status != BF_SUCCESS) { printf("[NEI] table get failed\n"); return; }
        bf_status = bf_rt_key_field_id_get(nbr_table, "hdr.ipv4.dst_ip", &kid_dst_ip);
        if (bf_status != BF_SUCCESS) { printf("[NEI] key id failed\n"); return; }
        bf_status = bf_rt_action_name_to_id(nbr_table, "SwitchIngress.ai_l2_rewrite", &aid_ai_l2_rewrite);
        if (bf_status != BF_SUCCESS) { printf("[NEI] action id failed\n"); return; }
        bf_status = bf_rt_data_field_id_with_action_get(nbr_table, "nh_mac", aid_ai_l2_rewrite, &did_nh_mac);
        if (bf_status != BF_SUCCESS) { printf("[NEI] data id failed\n"); return; }
        bf_status = bf_rt_table_key_allocate(nbr_table, &key);
        if (bf_status != BF_SUCCESS) { printf("[NEI] key alloc failed\n"); return; }
        bf_status = bf_rt_table_data_allocate(nbr_table, &data);
        if (bf_status != BF_SUCCESS) { printf("[NEI] data alloc failed\n"); return; }
        initialized = 1;
    }

    // Reset key/data for reuse
    bf_rt_table_key_reset(nbr_table, &key);
    bf_rt_table_action_data_reset(nbr_table, aid_ai_l2_rewrite, &data);

    uint32_t ip_host = ntohl(host_ip_be);
    bf_status = bf_rt_key_field_set_value(key, kid_dst_ip, ip_host);
    if (bf_status != BF_SUCCESS) { printf("[NEI] set key failed\n"); return; }

    uint64_t mac_val = 0;
    for (int i = 0; i < 6; ++i) mac_val = (mac_val << 8) | mac_bytes[i];
    bf_status = bf_rt_data_field_set_value(data, did_nh_mac, mac_val);
    if (bf_status != BF_SUCCESS) { printf("[NEI] set mac failed\n"); return; }

    bf_status = bf_rt_table_entry_add(nbr_table, session, dev_tgt, key, data);
    if (bf_status != BF_SUCCESS) {
        // 如果已经存在，可以尝试修改（部分版本支持 entry_mod）
        // bf_rt_table_entry_mod(...)
    }
    bf_status = bf_rt_session_complete_operations(session);
}

// Program or update neighbor entry: dst_ip -> nh_mac
static void program_neighbor_dynamic(const bf_rt_info_hdl *bfrt_info,
                                     bf_rt_session_hdl *session,
                                     const bf_rt_target_t *dev_tgt,
                                     uint32_t host_ip_be, // network order
                                     const uint8_t mac_bytes[6])
{
    static int initialized = 0;
    static bf_rt_table_hdl *nbr_table = NULL;
    static bf_rt_id_t kid_dst_ip = 0;
    static bf_rt_id_t aid_ai_l2_rewrite = 0;
    static bf_rt_id_t did_nh_mac = 0;
    static bf_rt_table_key_hdl *key = NULL;
    static bf_rt_table_data_hdl *data = NULL;

    bf_status_t bf_status;

    if (!initialized) {
        bf_status = bf_rt_table_from_name_get(bfrt_info, "SwitchIngress.t_neighbor", &nbr_table);
        if (bf_status != BF_SUCCESS) { printf("[NEI] table get failed\n"); return; }
        bf_status = bf_rt_key_field_id_get(nbr_table, "hdr.ipv4.dst_ip", &kid_dst_ip);
        if (bf_status != BF_SUCCESS) { printf("[NEI] key id failed\n"); return; }
        bf_status = bf_rt_action_name_to_id(nbr_table, "SwitchIngress.ai_l2_rewrite", &aid_ai_l2_rewrite);
        if (bf_status != BF_SUCCESS) { printf("[NEI] action id failed\n"); return; }
        bf_status = bf_rt_data_field_id_with_action_get(nbr_table, "nh_mac", aid_ai_l2_rewrite, &did_nh_mac);
        if (bf_status != BF_SUCCESS) { printf("[NEI] data id failed\n"); return; }
        bf_status = bf_rt_table_key_allocate(nbr_table, &key);
        if (bf_status != BF_SUCCESS) { printf("[NEI] key alloc failed\n"); return; }
        bf_status = bf_rt_table_data_allocate(nbr_table, &data);
        if (bf_status != BF_SUCCESS) { printf("[NEI] data alloc failed\n"); return; }
        initialized = 1;
    }

    // Reset key/data for reuse
    bf_rt_table_key_reset(nbr_table, &key);
    bf_rt_table_action_data_reset(nbr_table, aid_ai_l2_rewrite, &data);

    uint32_t ip_host = ntohl(host_ip_be);
    bf_status = bf_rt_key_field_set_value(key, kid_dst_ip, ip_host);
    if (bf_status != BF_SUCCESS) { printf("[NEI] set key failed\n"); return; }

    uint64_t mac_val = 0;
    for (int i = 0; i < 6; ++i) mac_val = (mac_val << 8) | mac_bytes[i];
    bf_status = bf_rt_data_field_set_value(data, did_nh_mac, mac_val);
    if (bf_status != BF_SUCCESS) { printf("[NEI] set mac failed\n"); return; }

    bf_status = bf_rt_table_entry_add(nbr_table, session, dev_tgt, key, data);
    if (bf_status != BF_SUCCESS) {
        // 如果已经存在，可以尝试修改（部分版本支持 entry_mod）
        // bf_rt_table_entry_mod(...)
    }
    bf_status = bf_rt_session_complete_operations(session);
}

int process_packet_from_p4(p4_channel_t *channel, upload_h *upload)
{
    int rx_len = 0;

    /* Header structures */
    rx_len = recvfrom(channel->sockfd, channel->recvbuf,
                      PKTBUF_SIZE, 0, 0, 0);
    if (rx_len < 0)
    {
        printf("Recv failed\n");
        return -1;
    }

    if (rx_len == 0)
    {
        // printf("Recv zero\n");
        return 0;
    }

    struct ethhdr *eth_h = (struct ethhdr *)channel->recvbuf;

    if (ntohs(eth_h->h_proto) == ETHER_TYPE_UPLOAD)
    { // check polling header
        memcpy(upload, (upload_h *)((char *)eth_h + sizeof(struct ethhdr)), sizeof(upload_h));
        return rx_len - sizeof(struct ethhdr);
    } else {
        // printf("Received non-uploading packet, proto: 0x%04x\n", ntohs(eth_h->h_proto));
        return 0;
    }
    return 0;
}

int create_p4_channel(p4_channel_t *channel)
{
    struct ifreq cpuif_req;
    struct sockaddr_ll sock_addr;
    int sock_addrlen = sizeof(sock_addr);
    char cpuif_name[IFNAMSIZ];

    /* Get interface name */
    strcpy(cpuif_name, CPUIF_NAME);

    channel->sockfd = socket(PF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    /* Open RAW socket to send on */
    if (channel->sockfd == -1)
    {
        perror("socket");
        return -1;
    }

    memset(&cpuif_req, 0, sizeof(struct ifreq));
    strncpy(cpuif_req.ifr_name, cpuif_name, IFNAMSIZ - 1);
    ioctl(channel->sockfd, SIOCGIFFLAGS, &cpuif_req);
    cpuif_req.ifr_flags |= IFF_PROMISC;
    ioctl(channel->sockfd, SIOCSIFFLAGS, &cpuif_req);

    if (setsockopt(channel->sockfd, SOL_SOCKET, SO_BINDTODEVICE,
                   cpuif_name, IFNAMSIZ - 1) == -1)
    {
        perror("SO_BINDTODEVICE");
        close(channel->sockfd);
        return -1;
    }

    /* Construct the Ethernet header */
    memset(channel->recvbuf, 0, PKTBUF_SIZE);

    return 0;
}

int main()
{
    bf_status_t bf_status;
    switch_t iswitch;
    bf_switchd_context_t *switchd_ctx;
    bf_rt_target_t *dev_tgt = &iswitch.dev_tgt;
    const bf_rt_info_hdl *bfrt_info = 0;
    bf_rt_session_hdl **session = &iswitch.session;

    dev_tgt->dev_id = 0;
    dev_tgt->pipe_id = BF_DEV_PIPE_ALL;

    // Initialize and set the bf_switchd
    switchd_ctx = (bf_switchd_context_t *)
        calloc(1, sizeof(bf_switchd_context_t));
    if (switchd_ctx == 0)
    {
        printf("Cannot allocate switchd context\n");
        return -1;
    }
    const char *P4_PROG_NAME = "simple_forward";
    switchd_setup(switchd_ctx, P4_PROG_NAME);
    printf("\nbf_switchd is initialized successfully!\n");

    // Get BfRtInfo and create the bf_runtime session
    bfrt_setup(dev_tgt, &bfrt_info, P4_PROG_NAME, session);
    printf("bfrtInfo is got and session is created successfully!\n");

    // Set up the portable using C bf_pm api, instead of BF_RT CPP
    port_setup(dev_tgt, PORT_LIST, ARRLEN(PORT_LIST));
    printf("$PORT table is set up successfully!\n");

    // Program ARP reply table (gateway IP -> reply MAC/IP)
    {
        bf_rt_table_hdl *arp_table;
        bf_rt_table_key_hdl *arp_key;
        bf_rt_table_data_hdl *arp_data;
        bf_rt_id_t kid_target_ip;
        bf_rt_id_t aid_ai_arp_reply;
        bf_rt_id_t did_if_mac;
        bf_rt_id_t did_if_ip;

        bf_status = bf_rt_table_from_name_get(bfrt_info, "SwitchIngress.t_arp_reply", &arp_table);
        assert(bf_status == BF_SUCCESS);
        bf_status = bf_rt_table_key_allocate(arp_table, &arp_key);
        assert(bf_status == BF_SUCCESS);
        bf_status = bf_rt_table_data_allocate(arp_table, &arp_data);
        assert(bf_status == BF_SUCCESS);

        bf_status = bf_rt_key_field_id_get(arp_table, "hdr.arp.target_ip", &kid_target_ip);
        assert(bf_status == BF_SUCCESS);
        bf_status = bf_rt_action_name_to_id(arp_table, "SwitchIngress.ai_arp_reply", &aid_ai_arp_reply);
        assert(bf_status == BF_SUCCESS);
        bf_status = bf_rt_data_field_id_with_action_get(arp_table, "if_mac", aid_ai_arp_reply, &did_if_mac);
        assert(bf_status == BF_SUCCESS);
        bf_status = bf_rt_data_field_id_with_action_get(arp_table, "if_ip", aid_ai_arp_reply, &did_if_ip);
        assert(bf_status == BF_SUCCESS);

        for (size_t i = 0; i < sizeof(ARP_REPLY_LIST)/sizeof(ARP_REPLY_LIST[0]); ++i) {
            bf_rt_table_key_reset(arp_table, &arp_key);
            uint32_t ip_net;
            inet_pton(AF_INET, ARP_REPLY_LIST[i].target_ip, &ip_net);
            bf_status = bf_rt_key_field_set_value(arp_key, kid_target_ip, ntohl(ip_net));
            assert(bf_status == BF_SUCCESS);
            bf_rt_table_action_data_reset(arp_table, aid_ai_arp_reply, &arp_data);
            // MAC string to value (strip ':')
            uint64_t mac_val = 0;
            const char *m = ARP_REPLY_LIST[i].if_mac;
            unsigned int byte;
            for (int bi=0; bi<6; ++bi) {
                sscanf(m + bi*3, "%02x", &byte);
                mac_val = (mac_val << 8) | (byte & 0xFF);
            }
            bf_status = bf_rt_data_field_set_value(arp_data, did_if_mac, mac_val);
            assert(bf_status == BF_SUCCESS);
            uint32_t if_ip_net; inet_pton(AF_INET, ARP_REPLY_LIST[i].if_ip, &if_ip_net);
            bf_status = bf_rt_data_field_set_value(arp_data, did_if_ip, ntohl(if_ip_net));
            assert(bf_status == BF_SUCCESS);
            bf_status = bf_rt_table_entry_add(arp_table, *session, dev_tgt, arp_key, arp_data);
            assert(bf_status == BF_SUCCESS);
        }
        bf_status = bf_rt_session_complete_operations(*session); assert(bf_status == BF_SUCCESS);
        printf("ARP reply table programmed.\n");
    }

    // Program IPv4 LPM table (subnet prefix -> egress port + interface MAC/IP)
    {
        bf_rt_table_hdl *lpm_table;
        bf_rt_table_key_hdl *lpm_key;
        bf_rt_table_data_hdl *lpm_data;
        bf_rt_id_t kid_dst_ip;
    // Removed unused kid_prefix_len
        bf_rt_id_t aid_ai_route;
    bf_rt_id_t did_eport;
        bf_rt_id_t did_if_mac;
        bf_rt_id_t did_if_ip;

        bf_status = bf_rt_table_from_name_get(bfrt_info, "SwitchIngress.t_ipv4_lpm", &lpm_table);
        assert(bf_status == BF_SUCCESS);
        bf_status = bf_rt_table_key_allocate(lpm_table, &lpm_key); assert(bf_status == BF_SUCCESS);
        bf_status = bf_rt_table_data_allocate(lpm_table, &lpm_data); assert(bf_status == BF_SUCCESS);

        bf_status = bf_rt_key_field_id_get(lpm_table, "hdr.ipv4.dst_ip", &kid_dst_ip); assert(bf_status == BF_SUCCESS);
    // Use LPM key setter
        bf_status = bf_rt_action_name_to_id(lpm_table, "SwitchIngress.ai_route", &aid_ai_route); assert(bf_status == BF_SUCCESS);
        bf_status = bf_rt_data_field_id_with_action_get(lpm_table, "eport", aid_ai_route, &did_eport); assert(bf_status == BF_SUCCESS);
        bf_status = bf_rt_data_field_id_with_action_get(lpm_table, "if_mac", aid_ai_route, &did_if_mac); assert(bf_status == BF_SUCCESS);
        bf_status = bf_rt_data_field_id_with_action_get(lpm_table, "if_ip", aid_ai_route, &did_if_ip); assert(bf_status == BF_SUCCESS);

        for (size_t i = 0; i < sizeof(IPV4_ROUTE_LIST)/sizeof(IPV4_ROUTE_LIST[0]); ++i) {
            bf_rt_table_key_reset(lpm_table, &lpm_key);
            uint32_t net_ip; inet_pton(AF_INET, IPV4_ROUTE_LIST[i].prefix, &net_ip);
            bf_status = bf_rt_key_field_set_value_lpm(lpm_key, kid_dst_ip, ntohl(net_ip), IPV4_ROUTE_LIST[i].length);
            assert(bf_status == BF_SUCCESS);
            bf_rt_table_action_data_reset(lpm_table, aid_ai_route, &lpm_data);
            // Convert front-panel port string to dev_port
            bf_dev_port_t dev_port;
            char port_str_buf[32];
            strncpy(port_str_buf, IPV4_ROUTE_LIST[i].fp_port, sizeof(port_str_buf));
            port_str_buf[sizeof(port_str_buf)-1] = '\0';
            bf_status = bf_pm_port_str_to_dev_port_get(dev_tgt->dev_id, port_str_buf, &dev_port); assert(bf_status == BF_SUCCESS);
            bf_status = bf_rt_data_field_set_value(lpm_data, did_eport, dev_port); assert(bf_status == BF_SUCCESS);
            // MAC encode
            uint64_t mac_val=0; unsigned int byte; const char *m=IPV4_ROUTE_LIST[i].if_mac;
            for(int bi=0; bi<6; ++bi){ sscanf(m + bi*3, "%02x", &byte); mac_val = (mac_val<<8)|(byte&0xFF);} 
            bf_status = bf_rt_data_field_set_value(lpm_data, did_if_mac, mac_val); assert(bf_status == BF_SUCCESS);
            uint32_t if_ip_net; inet_pton(AF_INET, IPV4_ROUTE_LIST[i].if_ip, &if_ip_net);
            bf_status = bf_rt_data_field_set_value(lpm_data, did_if_ip, ntohl(if_ip_net)); assert(bf_status == BF_SUCCESS);
            bf_status = bf_rt_table_entry_add(lpm_table, *session, dev_tgt, lpm_key, lpm_data); assert(bf_status == BF_SUCCESS);
        }
        bf_status = bf_rt_session_complete_operations(*session); assert(bf_status == BF_SUCCESS);
        printf("IPv4 LPM table programmed.\n");
    }

    // Program neighbor table (host IP -> next-hop MAC)
    {
        bf_rt_table_hdl *nbr_table;
        bf_rt_table_key_hdl *nbr_key;
        bf_rt_table_data_hdl *nbr_data;
        bf_rt_id_t kid_dst_ip;
        bf_rt_id_t aid_ai_l2_rewrite;
        bf_rt_id_t did_nh_mac;

        bf_status = bf_rt_table_from_name_get(bfrt_info, "SwitchIngress.t_neighbor", &nbr_table);
        assert(bf_status == BF_SUCCESS);
        bf_status = bf_rt_table_key_allocate(nbr_table, &nbr_key); assert(bf_status == BF_SUCCESS);
        bf_status = bf_rt_table_data_allocate(nbr_table, &nbr_data); assert(bf_status == BF_SUCCESS);
        bf_status = bf_rt_key_field_id_get(nbr_table, "hdr.ipv4.dst_ip", &kid_dst_ip); assert(bf_status == BF_SUCCESS);
        bf_status = bf_rt_action_name_to_id(nbr_table, "SwitchIngress.ai_l2_rewrite", &aid_ai_l2_rewrite); assert(bf_status == BF_SUCCESS);
        bf_status = bf_rt_data_field_id_with_action_get(nbr_table, "nh_mac", aid_ai_l2_rewrite, &did_nh_mac); assert(bf_status == BF_SUCCESS);

        for (size_t i=0; i< sizeof(NEIGHBOR_LIST)/sizeof(NEIGHBOR_LIST[0]); ++i) {
            bf_rt_table_key_reset(nbr_table, &nbr_key);
            uint32_t ip_net; inet_pton(AF_INET, NEIGHBOR_LIST[i].dst_ip, &ip_net);
            bf_status = bf_rt_key_field_set_value(nbr_key, kid_dst_ip, ntohl(ip_net)); assert(bf_status == BF_SUCCESS);
            bf_rt_table_action_data_reset(nbr_table, aid_ai_l2_rewrite, &nbr_data);
            uint64_t mac_val=0; unsigned int byte; const char *m=NEIGHBOR_LIST[i].nh_mac;
            for(int bi=0; bi<6; ++bi){ sscanf(m + bi*3, "%02x", &byte); mac_val=(mac_val<<8)|(byte&0xFF);} 
            bf_status = bf_rt_data_field_set_value(nbr_data, did_nh_mac, mac_val); assert(bf_status == BF_SUCCESS);
            bf_status = bf_rt_table_entry_add(nbr_table, *session, dev_tgt, nbr_key, nbr_data); assert(bf_status == BF_SUCCESS);
        }
        bf_status = bf_rt_session_complete_operations(*session); assert(bf_status == BF_SUCCESS);
        printf("Neighbor table programmed (pre-populated entries).\n");
    }

    // while(1);

    // set up CPU-Dataplane channel
    p4_channel_t channel;
    int status;
    status = create_p4_channel(&channel);
    if (status == 0)
    {
        printf("upload channel created\n");
    }
    upload_h upload;
    // Set up the portable using C bf_pm api, instead of BF_RT CPP
    while (1)
    {

        // Receive packet
        status = process_packet_from_p4(&channel, &upload);
        if (status > 0)
        {
            printf("Debug: Recv uploading\n");
            print_upload_h(&upload);
            // Skip learning on zero MAC (IPv4 miss punt)
            int mac_is_zero = 1;
            for (int i = 0; i < 6; ++i) { if (upload.mac.addr[i] != 0) { mac_is_zero = 0; break; } }
            if (!mac_is_zero) {
                // Learn neighbor: use upload.src_ip (host IP) and upload.mac
                program_neighbor_dynamic(bfrt_info, *session, dev_tgt, upload.src_ip, upload.mac.addr);
            } else {
                printf("[NEI] Skip learning: zero MAC in upload (likely non-ARP event)\n");
            }
        }
    }
    return 0;
}