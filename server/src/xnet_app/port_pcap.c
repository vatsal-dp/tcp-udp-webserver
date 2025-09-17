#include <string.h>
#include <time.h>
#include <stdlib.h>
#include "pcap_device.h"
#include "xnet_tiny.h"

static pcap_t *pcap;

// pcap
const char *ip_str = "192.168.254.1";
const char my_mac_addr[] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88};
/**
 * Initialize network driver
 * @return 0 success, others fail
 */
xnet_err_t xnet_driver_open(uint8_t *mac_addr)
{
    memcpy(mac_addr, my_mac_addr, sizeof(my_mac_addr));
    pcap = pcap_device_open(ip_str, mac_addr, 1);
    if (pcap == (pcap_t *)0)
    {
        exit(-1);
    }
    return XNET_ERR_OK;
}

/**
 * Send data
 * @param frame Data start address
 * @param size Data length
 * @return 0 - Success, others fail
 */
xnet_err_t xnet_driver_send(xnet_packet_t *packet)
{
    return pcap_device_send(pcap, packet->data, packet->size);
}

/**
 * Read data
 * @param frame Data storage location
 * @param size Data length
 * @return 0 - Success, others fail
 */
xnet_err_t xnet_driver_read(xnet_packet_t **packet)
{
    uint16_t size;
    xnet_packet_t *r_packet = xnet_alloc_for_read(XNET_CFG_PACKET_MAX_SIZE);

    size = pcap_device_read(pcap, r_packet->data, XNET_CFG_PACKET_MAX_SIZE);
    if (size)
    {
        r_packet->size = size;
        *packet = r_packet;
        return XNET_ERR_OK;
    }

    return XNET_ERR_IO;
}

/**
 * Get time elapsed since program start
 * @return Program system time
 */
const xnet_time_t xsys_get_time(void)
{
    static uint32_t pre = 0;

    // The following part is for debugging only
#if 0
    uint32_t c = clock() / CLOCKS_PER_SEC;
    if (c != pre) {
        printf("sec: %d, 100ms: %d\n", c, (xnet_time_t)(clock()  * 10 / CLOCKS_PER_SEC));
        pre = c;
    }
#endif
    return (xnet_time_t)(clock() / CLOCKS_PER_SEC);
}