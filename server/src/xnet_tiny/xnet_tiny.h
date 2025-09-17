#ifndef XNET_TINY_H
#define XNET_TINY_H

#include <stdint.h>

#define XNET_CFG_NETIF_IP {192, 168, 254, 2} // Local NIC IP
#define XNET_CFG_PACKET_MAX_SIZE 1516        // Max packet size for send/receive
#define XARP_CFG_ENTRY_OK_TMO (5)            // ARP entry timeout
#define XARP_CFG_ENTRY_PENDING_TMO (1)       // ARP entry pending timeout
#define XARP_CFG_MAX_RETRIES 4               // ARP pending retries
#define XUDP_CFG_MAX_UDP 10                  // Max UDP connections
#define XTCP_CFG_MAX_TCP 40                  // Max TCP connections
#define XTCP_CFG_RTX_BUF_SIZE 2048           // TCP buffer size

#pragma pack(1)

#define XNET_IPV4_ADDR_SIZE 4 // IP address length
#define XNET_MAC_ADDR_SIZE 6  // MAC address length

typedef struct _xether_hdr_t
{
    uint8_t dest[XNET_MAC_ADDR_SIZE]; // Destination MAC
    uint8_t src[XNET_MAC_ADDR_SIZE];  // Source MAC
    uint16_t protocol;                // Protocol/Length
} xether_hdr_t;

#define XARP_HW_ETHER 0x1 // Ethernet
#define XARP_REQUEST 0x1  // ARP request
#define XARP_REPLY 0x2    // ARP reply

typedef struct _xarp_packet_t
{
    uint16_t hw_type, pro_type;             // Hardware/Protocol type
    uint8_t hw_len, pro_len;                // Hardware/Protocol length
    uint16_t opcode;                        // Request/Reply
    uint8_t sender_mac[XNET_MAC_ADDR_SIZE]; // Sender MAC
    uint8_t sender_ip[XNET_IPV4_ADDR_SIZE]; // Sender IP
    uint8_t target_mac[XNET_MAC_ADDR_SIZE]; // Target MAC
    uint8_t target_ip[XNET_IPV4_ADDR_SIZE]; // Target IP
} xarp_packet_t;

typedef struct _xip_hdr_t
{
    uint8_t hdr_len : 4;                  // Header length (4 bytes unit)
    uint8_t version : 4;                  // Version
    uint8_t tos;                          // Type of service
    uint16_t total_len;                   // Total length
    uint16_t id;                          // Identifier
    uint16_t flags_fragment;              // Flags/Fragment
    uint8_t ttl;                          // Time to live
    uint8_t protocol;                     // Protocol
    uint16_t hdr_checksum;                // Header checksum
    uint8_t src_ip[XNET_IPV4_ADDR_SIZE];  // Source IP
    uint8_t dest_ip[XNET_IPV4_ADDR_SIZE]; // Destination IP
} xip_hdr_t;

typedef struct _xicmp_hdr_t
{
    uint8_t type;      // Type
    uint8_t code;      // Code
    uint16_t checksum; // Checksum
    uint16_t id;       // Identifier
    uint16_t seq;      // Sequence
} xicmp_hdr_t;

typedef struct _xudp_hdr_t
{
    uint16_t src_port, dest_port; // Source/Destination port
    uint16_t total_len;           // Packet length
    uint16_t checksum;            // Checksum
} xudp_hdr_t;

typedef struct _xtcp_hdr_t
{
    uint16_t src_port, dest_port; // Source/Destination port
    uint32_t seq;                 // Sequence number
    uint32_t ack;                 // Ack number
    union
    {
        struct
        {

#define XTCP_FLAG_FIN (1 << 0)
#define XTCP_FLAG_SYN (1 << 1)
#define XTCP_FLAG_RST (1 << 2)
#define XTCP_FLAG_ACK (1 << 4)

            uint16_t flags : 6;    // Flags
            uint16_t reserved : 6; // Reserved
            uint16_t hdr_len : 4;  // Header length (4 bytes unit)
        };
        uint16_t all;
    } hdr_flags;
    uint16_t window;     // Window size
    uint16_t checksum;   // Checksum
    uint16_t urgent_ptr; // Urgent pointer
} xtcp_hdr_t;
#pragma pack()

typedef enum _xnet_err_t
{
    XNET_ERR_OK = 0,
    XNET_ERR_IO = -1,
    XNET_ERR_NONE = -2,
    XNET_ERR_BINDED = -3,
    XNET_ERR_PARAM = -4,
    XNET_ERR_MEM = -5,
    XNET_ERR_STATE = -6,
    XNET_ERR_WIN_0 = -8,
} xnet_err_t;

typedef struct _xnet_packet_t
{
    uint16_t size;                             // Valid data size
    uint8_t *data;                             // Data start address
    uint8_t payload[XNET_CFG_PACKET_MAX_SIZE]; // Max payload
} xnet_packet_t;

typedef uint32_t xnet_time_t; // Time type, returns elapsed 100ms
const xnet_time_t xsys_get_time(void);
int xnet_check_tmo(xnet_time_t *time, uint32_t sec);

xnet_packet_t *xnet_alloc_for_send(uint16_t data_size);
xnet_packet_t *xnet_alloc_for_read(uint16_t data_size);
void truncate_packet(xnet_packet_t *packet, uint16_t size);

xnet_err_t xnet_driver_open(uint8_t *mac_addr);
xnet_err_t xnet_driver_send(xnet_packet_t *packet);
xnet_err_t xnet_driver_read(xnet_packet_t **packet);

typedef enum _xnet_protocol_t
{
    XNET_PROTOCOL_ARP = 0x0806, // ARP
    XNET_PROTOCOL_IP = 0x0800,  // IP
    XNET_PROTOCOL_ICMP = 1,     // ICMP
    XNET_PROTOCOL_UDP = 17,     // UDP
    XNET_PROTOCOL_TCP = 6,      // TCP
} xnet_protocol_t;

typedef union _xipaddr_t
{
    uint8_t array[XNET_IPV4_ADDR_SIZE]; // IP as array
    uint32_t addr;                      // IP as uint32
} xipaddr_t;

#define XARP_ENTRY_FREE 0      // ARP entry free
#define XARP_ENTRY_OK 1        // ARP entry resolved
#define XARP_ENTRY_RESOLVING 2 // ARP entry resolving
#define XARP_TIMER_PERIOD 1    // ARP scan period

typedef struct _xarp_entry_t
{
    xipaddr_t ipaddr;                    // IP address
    uint8_t macaddr[XNET_MAC_ADDR_SIZE]; // MAC address
    uint8_t state;                       // State
    uint16_t tmo;                        // Timeout
    uint8_t retry_cnt;                   // Retry count
} xarp_entry_t;

void xarp_init(void);
xnet_err_t xarp_make_request(const xipaddr_t *ipaddr);
void xarp_in(xnet_packet_t *packet);
xnet_err_t xarp_resolve(const xipaddr_t *ipaddr, uint8_t **mac_addr);

void xarp_poll(void);

#define XNET_VERSION_IPV4 4    // IPV4
#define XNET_IP_DEFAULT_TTL 64 // Default IP TTL
void xip_init(void);
void xip_in(xnet_packet_t *packet);
xnet_err_t xip_out(xnet_protocol_t protocol, xipaddr_t *dest_ip, xnet_packet_t *packet);

#define XICMP_CODE_ECHO_REQUEST 8 // Echo request
#define XICMP_CODE_ECHO_REPLY 0   // Echo reply
#define XICMP_TYPE_UNREACH 3      // Destination unreachable
#define XICMP_CODE_PORT_UNREACH 3 // Port unreachable
#define XICMP_CODE_PRO_UNREACH 2  // Protocol unreachable
void xicmp_init(void);
void xicmp_in(xipaddr_t *src_ip, xnet_packet_t *packet);
xnet_err_t xicmp_dest_unreach(uint8_t code, xip_hdr_t *ip_hdr);

typedef struct _xudp_t xudp_t;
typedef xnet_err_t (*xudp_handler_t)(xudp_t *udp, xipaddr_t *src_ip, uint16_t src_port, xnet_packet_t *packet);
struct _xudp_t
{
    enum
    {
        XUDP_STATE_FREE, // UDP unused
        XUDP_STATE_USED, // UDP used
    } state;             // State

    uint16_t local_port;    // Local port
    xudp_handler_t handler; // Event callback
};

void xudp_init(void);
void xudp_in(xudp_t *udp, xipaddr_t *src_ip, xnet_packet_t *packet);
int xudp_out(xudp_t *udp, xipaddr_t *dest_ip, uint16_t dest_port, xnet_packet_t *packet);
xudp_t *xudp_open(xudp_handler_t handler);
void xudp_close(xudp_t *udp);
xudp_t *xudp_find(uint16_t port);
xnet_err_t xudp_bind(xudp_t *udp, uint16_t local_port);

typedef enum _xtcp_state_t
{
    XTCP_STATE_FREE,
    XTCP_STATE_CLOSED,
    XTCP_STATE_LISTEN,
    XTCP_STATE_SYNC_RECVD,
    XTCP_STATE_ESTABLISHED,
    XTCP_STATE_FIN_WAIT_1,
    XTCP_STATE_FIN_WAIT_2,
    XTCP_STATE_CLOSING,
    XTCP_STATE_TIMED_WAIT,
    XTCP_STATE_CLOSE_WAIT,
    XTCP_STATE_LAST_ACK,
} xtcp_state_t;

typedef enum _xtcp_conn_state_t
{
    XTCP_CONN_CONNECTED,
    XTCP_CONN_DATA_RECV,
    XTCP_CONN_CLOSED,
} xtcp_conn_state_t;

typedef struct _xtcp_buf_t
{
    uint16_t data_count, unacked_count;  // Data count/Unacked count
    uint16_t front, tail, next;          // Buffer positions
    uint8_t data[XTCP_CFG_RTX_BUF_SIZE]; // Buffer
} xtcp_buf_t;

#define XTCP_KIND_END 0
#define XTCP_KIND_MSS 2
#define XTCP_MSS_DEFAULT 1460

typedef struct _xtcp_t xtcp_t;
typedef xnet_err_t (*xtcp_handler_t)(xtcp_t *tcp, xtcp_conn_state_t event);
struct _xtcp_t
{
    xtcp_state_t state;               // State
    uint16_t local_port, remote_port; // Local/Remote port
    xipaddr_t remote_ip;              // Remote IP
    uint32_t unack_seq, next_seq;     // Sequence numbers
    uint32_t ack;                     // Ack number
    uint16_t remote_mss;              // Remote MSS
    uint16_t remote_win;              // Remote window
    xtcp_handler_t handler;           // Event callback
    xtcp_buf_t rx_buf, tx_buf;        // Buffers
};

void xtcp_init(void);
void xtcp_in(xipaddr_t *remote_ip, xnet_packet_t *packet);
xtcp_t *xtcp_open(xtcp_handler_t handler);
xnet_err_t xtcp_bind(xtcp_t *tcp, uint16_t local_port);
xnet_err_t xtcp_listen(xtcp_t *tcp);
xnet_err_t xtcp_close(xtcp_t *tcp);
uint16_t xtcp_read(xtcp_t *tcp, uint8_t *data, uint16_t size);
int xtcp_write(xtcp_t *tcp, uint8_t *data, uint16_t size);

void xnet_init(void);
void xnet_poll(void);

#endif // XNET_TINY_H
