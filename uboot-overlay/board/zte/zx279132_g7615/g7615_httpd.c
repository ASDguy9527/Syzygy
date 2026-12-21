// SPDX-License-Identifier: GPL-2.0+
/*
 * ZTE ZXHN G7615 V1 (ZX279132) Bare-Metal Web Recovery Server (`httpd`)
 *
 * Pure-RAM M3 milestone:
 *   - Responds to ARP, ICMP Echo (ping from PC), and HTTP/1.1 over TCP:80
 *   - 4 concurrent TCP connection slots (fast parallel browser GETs)
 *   - Streams POST /upload (multipart/form-data or raw) into DDR @ 0x84000000
 *     (up to 64 MiB, strictly below 0x90000000 DMA arena), strips MIME headers
 *     and boundary cleanly, and computes hardware-verified SHA-256
 *   - Zero Flash writes in M3 (worst case: power cycle restores untouched system)
 *   - WPS green LED (GPIO 38) blinks slowly when idle, fast during upload
 */

#include <command.h>
#include <console.h>
#include <cpu_func.h>
#include <dm.h>
#include <env.h>
#include <net.h>
#include <time.h>
#include <version.h>
#include <asm/io.h>
#include <linux/bitops.h>
#include <linux/delay.h>
#include <linux/string.h>
#include <u-boot/sha256.h>
#include "g7615_spinand.h"
#include "g7615_boot.h"

extern void zx_eth_poll_links(void);

#define HTTPD_PORT		80
#define HTTPD_MAX_CONNS		8
#define HTTPD_TCP_MSS		1460
#define HTTPD_TCP_WIN		61440
#define HTTPD_UPLOAD_ADDR	G7615_UPLOAD_ADDR
#define HTTPD_UPLOAD_MAX	G7615_UPLOAD_MAX	/* 192 MiB: 0x91000000..0x9d000000 */
#include "g7615_web_gz.h"

#define HTTPD_HDR_BUF_SZ	4096
#define HTTPD_RESP_BUF_SZ	8192

#define G7615_GPIO_BASE		SYZYGY_GPIO_BASE
#define G7615_GPIO_LED_WPS	SYZYGY_GPIO_LED_WPS
#define G7615_GPIO_KEY_RESET	SYZYGY_GPIO_KEY_RESET
#define G7615_GPIO_KEY_WPS	SYZYGY_GPIO_KEY_WPS
#define G7615_GPIO_KEY_WLAN	SYZYGY_GPIO_KEY_WLAN

#define TCP_FIN			0x01
#define TCP_SYN			0x02
#define TCP_RST			0x04
#define TCP_PSH			0x08
#define TCP_ACK			0x10

enum tcp_state {
	TCP_CLOSED = 0,
	TCP_SYN_RCVD,
	TCP_ESTABLISHED,
	TCP_FIN_WAIT,
};

struct tcp_conn {
	enum tcp_state state;
	u8 peer_mac[6];
	u32 peer_ip;		/* network byte order */
	u16 peer_port;		/* host byte order */
	u32 rcv_nxt;		/* host byte order */
	u32 snd_una;		/* host byte order */
	u32 snd_nxt;		/* host byte order */
	ulong last_rx_ms;
	ulong last_tx_ms;
	u8 unacked_rx;

	/* HTTP request header accumulation */
	bool hdr_done;
	bool is_upload;
	bool upload_owner;
	char hdr_buf[HTTPD_HDR_BUF_SZ];
	u32 hdr_len;
	u32 content_len;
	u32 body_rcvd;
	char boundary[128];

	/* HTTP response TX buffer (points to static html_resp_buf or per-conn resp_buf) */
	char resp_buf[4096];
	const u8 *tx_ptr;
	u32 tx_len;
	u32 tx_sent;		/* offset of snd_nxt relative to tx_ptr */
	u32 tx_acked;		/* offset of snd_una relative to tx_ptr */
	bool tx_close_after;
	bool reboot_after;
	bool boot_ram_after;
};

struct httpd_ctx {
	struct udevice *eth_dev;
	u8 my_mac[6];
	u32 my_ip;		/* network byte order */
	u32 iss;
	struct tcp_conn conns[HTTPD_MAX_CONNS];
	bool upload_busy;
	bool do_reboot;
	ulong reboot_at_ms;
	bool do_switch_ip;
	u32 pending_ip;
	ulong switch_ip_at_ms;
	bool do_boot_ram;
	ulong boot_ram_at_ms;
	int do_boot_slot; /* -1=none, 0=slot A, 1=slot B */
	ulong boot_slot_at_ms;

	/* Shared TX packet scratch & immutable index HTML response buffer */
	u8 tx_frame[1600];
	char html_resp_buf[HTTPD_RESP_BUF_SZ];
	u32 html_resp_len;

	/* Last completed upload metadata */
	bool has_upload;
	char upload_name[128];
	u32 upload_size;
	char upload_sha256[65];
	struct g7615_combo_info upload_combo;

	/* Stats */
	u32 http_reqs;
	u32 arp_replies;
	u32 icmp_replies;
	u32 dhcp_replies;
};

static struct httpd_ctx g_httpd;

/* Embedded Web Recovery UI is served gzipped from g7615_web_gz.h */

/* ==================== Minimal GPIO Helpers ==================== */
static int httpd_gpio_get(unsigned int gpio)
{
	ulong bank = G7615_GPIO_BASE + (ulong)(gpio >> 4) * 0x40UL;

	return !!(readw((void __iomem *)(bank + 0x14)) & BIT(gpio & 0xf));
}

static void httpd_gpio_set_led(unsigned int gpio, bool on)
{
	ulong bank = G7615_GPIO_BASE + (ulong)(gpio >> 4) * 0x40UL;
	u16 mask = BIT(gpio & 0xf);
	u16 dir;

	/* Active-low: on -> CLEAR (+0x1c), off -> SET (+0x18) */
	writew(mask, (void __iomem *)(bank + (on ? 0x1c : 0x18)));
	dir = readw((void __iomem *)bank);
	writew(dir | mask, (void __iomem *)bank);
}

/* ==================== Byte Order & Checksums ==================== */
static inline u16 rd16_be(const u8 *p)
{
	return ((u16)p[0] << 8) | p[1];
}

static inline u32 rd32_be(const u8 *p)
{
	return ((u32)p[0] << 24) | ((u32)p[1] << 16) | ((u32)p[2] << 8) | p[3];
}

static inline void wr16_be(u8 *p, u16 v)
{
	p[0] = v >> 8;
	p[1] = v & 0xff;
}

static inline void wr32_be(u8 *p, u32 v)
{
	p[0] = v >> 24;
	p[1] = (v >> 16) & 0xff;
	p[2] = (v >> 8) & 0xff;
	p[3] = v & 0xff;
}

static u32 csum_add(u32 sum, const u8 *buf, u32 len)
{
	while (len >= 2) {
		sum += ((u32)buf[0] << 8) | buf[1];
		buf += 2;
		len -= 2;
	}
	if (len)
		sum += (u32)buf[0] << 8;
	return sum;
}

static u16 csum_fold(u32 sum)
{
	while (sum >> 16)
		sum = (sum & 0xffff) + (sum >> 16);
	return (u16)(~sum);
}

static void httpd_eth_tx(struct httpd_ctx *h, const void *pkt, int len)
{
	const struct eth_ops *ops = eth_get_ops(h->eth_dev);

	ops->send(h->eth_dev, (void *)pkt, len);
}

/* ==================== ARP & ICMP Handlers ==================== */
static void httpd_handle_arp(struct httpd_ctx *h, const u8 *pkt, int len)
{
	u8 *out = h->tx_frame;
	u32 tpa;

	if (len < 42)
		return;
	if (rd16_be(pkt + 14) != 1 || rd16_be(pkt + 16) != 0x0800 ||
	    pkt[18] != 6 || pkt[19] != 4 || rd16_be(pkt + 20) != 1)
		return;

	memcpy(&tpa, pkt + 38, 4);
	if (tpa != h->my_ip)
		return;

	/* Ethernet header */
	memcpy(out + 0, pkt + 22, 6);
	memcpy(out + 6, h->my_mac, 6);
	wr16_be(out + 12, 0x0806);
	/* ARP reply */
	wr16_be(out + 14, 1);
	wr16_be(out + 16, 0x0800);
	out[18] = 6;
	out[19] = 4;
	wr16_be(out + 20, 2);
	memcpy(out + 22, h->my_mac, 6);
	memcpy(out + 28, &h->my_ip, 4);
	memcpy(out + 32, pkt + 22, 6);
	memcpy(out + 38, pkt + 28, 4);

	httpd_eth_tx(h, out, 42);
	h->arp_replies++;
}

static void httpd_send_garp(struct httpd_ctx *h)
{
	u8 out[42];

	memset(out, 0xff, 6);
	memcpy(out + 6, h->my_mac, 6);
	wr16_be(out + 12, 0x0806);
	wr16_be(out + 14, 1);
	wr16_be(out + 16, 0x0800);
	out[18] = 6;
	out[19] = 4;
	wr16_be(out + 20, 1);
	memcpy(out + 22, h->my_mac, 6);
	memcpy(out + 28, &h->my_ip, 4);
	memset(out + 32, 0x00, 6);
	memcpy(out + 38, &h->my_ip, 4);
	httpd_eth_tx(h, out, 42);
}

static void httpd_handle_icmp(struct httpd_ctx *h, const u8 *pkt, int len,
			      u32 ip_hdr_len, u32 ip_total_len)
{
	u8 *out = h->tx_frame;
	u32 icmp_len = ip_total_len - ip_hdr_len;
	const u8 *icmp = pkt + 14 + ip_hdr_len;
	u16 csum;

	if (icmp_len < 8 || icmp_len > 1480 || icmp[0] != 8 || icmp[1] != 0)
		return;

	/* Ethernet */
	memcpy(out + 0, pkt + 6, 6);
	memcpy(out + 6, h->my_mac, 6);
	wr16_be(out + 12, 0x0800);

	/* IPv4 (20B) */
	out[14] = 0x45;
	out[15] = 0;
	wr16_be(out + 16, (u16)(20 + icmp_len));
	wr16_be(out + 18, (u16)(h->iss++));
	wr16_be(out + 20, 0x4000);
	out[22] = 64;
	out[23] = 1;
	wr16_be(out + 24, 0);
	memcpy(out + 26, &h->my_ip, 4);
	memcpy(out + 30, pkt + 26, 4);
	csum = csum_fold(csum_add(0, out + 14, 20));
	wr16_be(out + 24, csum);

	/* ICMP Echo Reply */
	memcpy(out + 34, icmp, icmp_len);
	out[34] = 0;	/* Echo Reply */
	wr16_be(out + 36, 0);
	csum = csum_fold(csum_add(0, out + 34, icmp_len));
	wr16_be(out + 36, csum);

	httpd_eth_tx(h, out, 34 + icmp_len);
	h->icmp_replies++;
}

/* ==================== Minimal Built-in DHCP Server (UDP 67 <- 68) ==================== */
static void httpd_handle_dhcp(struct httpd_ctx *h, const u8 *pkt,
			      u32 ip_hdr_len, u32 ip_total_len)
{
	const u8 *udp = pkt + 14 + ip_hdr_len;
	u32 udp_total = ip_total_len - ip_hdr_len;
	const u8 *bootp;
	u32 bootp_len, off;
	u8 msg_type = 0, reply_type;
	u8 offer_ip[4], my_ipb[4], req_ip[4] = {0};
	bool has_req_ip = false;
	u8 *out = h->tx_frame;
	u8 *rep;
	u8 *opt;
	u32 rep_bootp_len, udp_len, ip_len, sum;
	u8 pseudo[12];

	if (udp_total < 8 + 240)
		return;
	if (rd16_be(udp + 0) != 68 || rd16_be(udp + 2) != 67)
		return;

	bootp = udp + 8;
	bootp_len = udp_total - 8;
	if (bootp[0] != 1 || bootp[1] != 1 || bootp[2] != 6)
		return;
	if (bootp[236] != 0x63 || bootp[237] != 0x82 ||
	    bootp[238] != 0x53 || bootp[239] != 0x63)
		return;

	/* Parse DHCP options for Option 53 (DHCP Message Type) */
	off = 240;
	while (off < bootp_len) {
		u8 code = bootp[off++];

		if (code == 0)
			continue;
		if (code == 255)
			break;
		if (off >= bootp_len)
			break;
		{
			u8 olen = bootp[off++];

			if (off + olen > bootp_len)
				break;
			if (code == 53 && olen >= 1)
				msg_type = bootp[off];
			else if (code == 50 && olen == 4) {
				memcpy(req_ip, bootp + off, 4);
				has_req_ip = true;
			}
			off += olen;
		}
	}

	if (msg_type == 1)
		reply_type = 2;		/* DISCOVER -> OFFER */
	else if (msg_type == 3)
		reply_type = 5;		/* REQUEST  -> ACK */
	else
		return;

	/* RFC 2131 RENEWING state puts client IP in ciaddr (bootp+12) without Option 50 */
	if (!has_req_ip && (bootp[12] | bootp[13] | bootp[14] | bootp[15])) {
		memcpy(req_ip, bootp + 12, 4);
		has_req_ip = true;
	}

	memcpy(my_ipb, &h->my_ip, 4);
	/* Honor client Requested IP (Option 50) if valid in our /24 subnet for instant renew */
	if (has_req_ip &&
	    req_ip[0] == my_ipb[0] && req_ip[1] == my_ipb[1] && req_ip[2] == my_ipb[2] &&
	    req_ip[3] >= 2 && req_ip[3] <= 254 && req_ip[3] != my_ipb[3]) {
		memcpy(offer_ip, req_ip, 4);
	} else {
		offer_ip[0] = my_ipb[0];
		offer_ip[1] = my_ipb[1];
		offer_ip[2] = my_ipb[2];
		offer_ip[3] = (my_ipb[3] == 108) ? 109 : 108;
	}

	/* Ethernet broadcast header */
	memset(out + 0, 0xff, 6);
	memcpy(out + 6, h->my_mac, 6);
	wr16_be(out + 12, 0x0800);

	/* BOOTP/DHCP reply payload (300 bytes standard minimum) */
	rep = out + 42;
	rep_bootp_len = 300;
	memset(rep, 0, rep_bootp_len);
	rep[0] = 2;			/* BOOTREPLY */
	rep[1] = 1;			/* Ethernet */
	rep[2] = 6;			/* MAC len */
	memcpy(rep + 4, bootp + 4, 4);	/* xid */
	memcpy(rep + 10, bootp + 10, 2);/* flags */
	memcpy(rep + 16, offer_ip, 4);	/* yiaddr */
	memcpy(rep + 20, my_ipb, 4);	/* siaddr */
	memcpy(rep + 28, bootp + 28, 16);/* chaddr */
	rep[236] = 0x63;
	rep[237] = 0x82;
	rep[238] = 0x53;
	rep[239] = 0x63;

	opt = rep + 240;
	*opt++ = 53; *opt++ = 1; *opt++ = reply_type;
	*opt++ = 54; *opt++ = 4; memcpy(opt, my_ipb, 4); opt += 4;
	*opt++ = 51; *opt++ = 4; wr32_be(opt, 3600); opt += 4;
	*opt++ = 1;  *opt++ = 4; opt[0] = 255; opt[1] = 255; opt[2] = 255; opt[3] = 0; opt += 4;
	*opt++ = 3;  *opt++ = 4; memcpy(opt, my_ipb, 4); opt += 4;
	*opt++ = 6;  *opt++ = 4; memcpy(opt, my_ipb, 4); opt += 4;
	*opt++ = 255;

	/* IPv4 header */
	udp_len = 8 + rep_bootp_len;
	ip_len = 20 + udp_len;
	out[14] = 0x45;
	out[15] = 0;
	wr16_be(out + 16, (u16)ip_len);
	wr16_be(out + 18, (u16)(h->iss++));
	wr16_be(out + 20, 0x4000);
	out[22] = 64;
	out[23] = 17;			/* UDP */
	wr16_be(out + 24, 0);
	memcpy(out + 26, my_ipb, 4);
	memset(out + 30, 0xff, 4);	/* 255.255.255.255 */
	wr16_be(out + 24, csum_fold(csum_add(0, out + 14, 20)));

	/* UDP header + checksum */
	wr16_be(out + 34, 67);
	wr16_be(out + 36, 68);
	wr16_be(out + 38, (u16)udp_len);
	wr16_be(out + 40, 0);
	memcpy(pseudo + 0, my_ipb, 4);
	memset(pseudo + 4, 0xff, 4);
	pseudo[8] = 0;
	pseudo[9] = 17;
	wr16_be(pseudo + 10, (u16)udp_len);
	sum = csum_add(0, pseudo, 12);
	sum = csum_add(sum, out + 34, udp_len);
	{
		u16 ucsum = csum_fold(sum);

		wr16_be(out + 40, ucsum ? ucsum : 0xffff);
	}

	httpd_eth_tx(h, out, 14 + ip_len);
	h->dhcp_replies++;
	printf("httpd: DHCP %s -> %u.%u.%u.%u\n",
	       reply_type == 2 ? "OFFER" : "ACK",
	       offer_ip[0], offer_ip[1], offer_ip[2], offer_ip[3]);
}

/* ==================== TCP Transmission Helper ==================== */
static void tcp_send_seg(struct httpd_ctx *h, const u8 peer_mac[6],
			 u32 peer_ip, u16 peer_port, u32 seq, u32 ack,
			 u8 flags, const u8 *data, u32 dlen)
{
	u8 *out = h->tx_frame;
	u32 tcp_hdr_len = (flags & TCP_SYN) ? 24 : 20;
	u32 tcp_len = tcp_hdr_len + dlen;
	u32 ip_len = 20 + tcp_len;
	u32 sum;
	u8 pseudo[12];

	if (dlen > HTTPD_TCP_MSS)
		dlen = HTTPD_TCP_MSS;

	/* Ethernet */
	memcpy(out + 0, peer_mac, 6);
	memcpy(out + 6, h->my_mac, 6);
	wr16_be(out + 12, 0x0800);

	/* IPv4 */
	out[14] = 0x45;
	out[15] = 0;
	wr16_be(out + 16, (u16)ip_len);
	wr16_be(out + 18, (u16)(h->iss++));
	wr16_be(out + 20, 0x4000);
	out[22] = 64;
	out[23] = 6;
	wr16_be(out + 24, 0);
	memcpy(out + 26, &h->my_ip, 4);
	memcpy(out + 30, &peer_ip, 4);
	wr16_be(out + 24, csum_fold(csum_add(0, out + 14, 20)));

	/* TCP header */
	wr16_be(out + 34, HTTPD_PORT);
	wr16_be(out + 36, peer_port);
	wr32_be(out + 38, seq);
	wr32_be(out + 42, ack);
	out[46] = (u8)((tcp_hdr_len / 4) << 4);
	out[47] = flags;
	wr16_be(out + 48, HTTPD_TCP_WIN);
	wr16_be(out + 50, 0);
	wr16_be(out + 52, 0);
	if (flags & TCP_SYN) {
		out[54] = 2;
		out[55] = 4;
		wr16_be(out + 56, HTTPD_TCP_MSS);
	}
	if (dlen)
		memcpy(out + 34 + tcp_hdr_len, data, dlen);

	/* TCP checksum */
	memcpy(pseudo + 0, &h->my_ip, 4);
	memcpy(pseudo + 4, &peer_ip, 4);
	pseudo[8] = 0;
	pseudo[9] = 6;
	wr16_be(pseudo + 10, (u16)tcp_len);
	sum = csum_add(0, pseudo, 12);
	sum = csum_add(sum, out + 34, tcp_len);
	wr16_be(out + 50, csum_fold(sum));

	httpd_eth_tx(h, out, 14 + ip_len);
}

static void conn_close(struct httpd_ctx *h, struct tcp_conn *c, const char *reason)
{
	if (c->is_upload && c->body_rcvd < c->content_len) {
		printf("httpd: upload aborted (%s): rcvd=%u/%u rcv_nxt=0x%08x\n",
		       reason, c->body_rcvd, c->content_len, c->rcv_nxt);
	}
	if (c->upload_owner) {
		h->upload_busy = false;
		c->upload_owner = false;
	}
	c->state = TCP_CLOSED;
}

static void conn_pump_tx(struct httpd_ctx *h, struct tcp_conn *c)
{
	u32 in_flight = c->tx_sent - c->tx_acked;

	if (!c->tx_ptr || c->state != TCP_ESTABLISHED)
		return;

	/* Allow up to 4 segments in flight for snappy browser page loads */
	while (c->tx_sent < c->tx_len && in_flight < 4U * HTTPD_TCP_MSS) {
		u32 chunk = c->tx_len - c->tx_sent;
		u8 fl = TCP_ACK;

		if (chunk > HTTPD_TCP_MSS)
			chunk = HTTPD_TCP_MSS;
		if (c->tx_sent + chunk == c->tx_len) {
			fl |= TCP_PSH;
			if (c->tx_close_after)
				fl |= TCP_FIN;
		}
		tcp_send_seg(h, c->peer_mac, c->peer_ip, c->peer_port,
			     c->snd_una + c->tx_sent - c->tx_acked,
			     c->rcv_nxt, fl, c->tx_ptr + c->tx_sent, chunk);
		c->tx_sent += chunk;
		c->snd_nxt += chunk;
		if (fl & TCP_FIN) {
			c->snd_nxt++;
			c->state = TCP_FIN_WAIT;
		}
		c->last_tx_ms = get_timer(0);
		c->unacked_rx = 0;
		in_flight = c->tx_sent - c->tx_acked;
	}
}

static void conn_start_bin_resp(struct httpd_ctx *h, struct tcp_conn *c,
				const char *fname, u32 bin_len)
{
	/* Dump data was placed at G7615_DUMP_ADDR + 512; prepend HTTP headers right before it */
	char hdr[512];
	int hlen = snprintf(hdr, sizeof(hdr),
			    "HTTP/1.1 200 OK\r\n"
			    "Content-Type: application/octet-stream\r\n"
			    "Content-Disposition: attachment; filename=\"%s\"\r\n"
			    "Content-Length: %u\r\n"
			    "Connection: close\r\n"
			    "Cache-Control: no-store\r\n\r\n",
			    fname, bin_len);
	u8 *start = (u8 *)(G7615_DUMP_ADDR + 512UL - (ulong)hlen);

	memcpy(start, hdr, hlen);
	c->tx_ptr = start;
	c->tx_len = (u32)hlen + bin_len;
	c->tx_sent = 0;
	c->tx_acked = 0;
	c->tx_close_after = true;
	c->reboot_after = false;
	c->boot_ram_after = false;
	c->last_rx_ms = get_timer(0);
	conn_pump_tx(h, c);
}

static void conn_start_resp(struct httpd_ctx *h, struct tcp_conn *c,
			    const char *status, const char *ctype,
			    const char *body, u32 body_len, bool reboot_after)
{
	int hlen;

	if (body == (const char *)g_index_html_gz) {
		if (!h->html_resp_len) {
			hlen = snprintf(h->html_resp_buf, sizeof(h->html_resp_buf),
					"HTTP/1.1 %s\r\n"
					"Content-Type: %s\r\n"
					"Content-Encoding: gzip\r\n"
					"Vary: Accept-Encoding\r\n"
					"Content-Length: %u\r\n"
					"Connection: close\r\n"
					"Cache-Control: no-store\r\n\r\n",
					status, ctype, body_len);
			if (hlen + body_len < sizeof(h->html_resp_buf)) {
				memcpy(h->html_resp_buf + hlen, body, body_len);
				h->html_resp_len = hlen + body_len;
			}
		}
		c->tx_ptr = (const u8 *)h->html_resp_buf;
		c->tx_len = h->html_resp_len;
	} else {
		/* Per-connection response buffer: zero aliasing across concurrent slots */
		char tmp[3600];
		u32 bl = body_len < sizeof(tmp) ? body_len : sizeof(tmp) - 1;

		memcpy(tmp, body, bl);
		tmp[bl] = '\0';
		hlen = snprintf(c->resp_buf, sizeof(c->resp_buf),
				"HTTP/1.1 %s\r\n"
				"Content-Type: %s\r\n"
				"Content-Length: %u\r\n"
				"Connection: close\r\n"
				"Cache-Control: no-store\r\n\r\n%s",
				status, ctype, bl, tmp);
		c->tx_ptr = (const u8 *)c->resp_buf;
		c->tx_len = hlen;
	}

	c->tx_sent = 0;
	c->tx_acked = 0;
	c->tx_close_after = true;
	c->reboot_after = reboot_after;
	c->boot_ram_after = false;
	c->last_rx_ms = get_timer(0);
	conn_pump_tx(h, c);
}

/* ==================== HTTP Request & Streaming Upload Logic ==================== */
static const char *find_ci(const char *hay, const char *needle)
{
	size_t nlen = strlen(needle);

	for (; *hay; hay++) {
		size_t i;

		for (i = 0; i < nlen; i++) {
			char a = hay[i], b = needle[i];

			if (!a)
				return NULL;
			if (a >= 'A' && a <= 'Z')
				a += 32;
			if (b >= 'A' && b <= 'Z')
				b += 32;
			if (a != b)
				break;
		}
		if (i == nlen)
			return hay;
	}
	return NULL;
}

static void finish_upload(struct httpd_ctx *h, struct tcp_conn *c)
{
	u8 *base = (u8 *)HTTPD_UPLOAD_ADDR;
	u8 *payload = base;
	u32 plen = c->body_rcvd;
	u8 digest[SHA256_SUM_LEN];
	char fname[128] = "firmware.bin";
	char jbuf[768];
	int i;

	if (c->boundary[0]) {
		/* Strip multipart/form-data header and trailing \r\n--<boundary> */
		u32 scan_max = plen < 2048 ? plen : 2048;
		u8 *hdr_end = NULL;

		for (i = 0; i + 4 <= (int)scan_max; i++) {
			if (base[i] == '\r' && base[i + 1] == '\n' &&
			    base[i + 2] == '\r' && base[i + 3] == '\n') {
				hdr_end = base + i;
				break;
			}
		}
		if (hdr_end) {
			/* Extract filename="..." if present */
			char part_hdr[512];
			u32 ph_len = (u32)(hdr_end - base);
			const char *fn;

			if (ph_len >= sizeof(part_hdr))
				ph_len = sizeof(part_hdr) - 1;
			memcpy(part_hdr, base, ph_len);
			part_hdr[ph_len] = '\0';
			fn = strstr(part_hdr, "filename=\"");
			if (fn) {
				const char *endq;

				fn += 10;
				endq = strchr(fn, '"');
				if (endq && endq > fn) {
					size_t fl = endq - fn;

					if (fl >= sizeof(fname))
						fl = sizeof(fname) - 1;
					memcpy(fname, fn, fl);
					fname[fl] = '\0';
				}
			}

			payload = hdr_end + 4;
			plen = c->body_rcvd - (u32)(payload - base);

			/* Search backward in last 256 bytes for "\r\n--" + boundary */
			{
				char marker[140];
				size_t mlen;
				u32 tail_start = plen > 256 ? plen - 256 : 0;

				snprintf(marker, sizeof(marker), "\r\n--%s", c->boundary);
				mlen = strlen(marker);
				if (plen >= mlen) {
					for (i = (int)(plen - mlen); i >= (int)tail_start; i--) {
						if (!memcmp(payload + i, marker, mlen)) {
							plen = (u32)i;
							break;
						}
					}
				}
			}

			if (payload != base && plen > 0)
				memmove(base, payload, plen);
		}
	}

	g7615_wdt_kick();
	sha256_csum_wd(base, plen, digest, CHUNKSZ_SHA256);
	g7615_wdt_kick();
	for (i = 0; i < SHA256_SUM_LEN; i++)
		sprintf(h->upload_sha256 + i * 2, "%02x", digest[i]);
	h->upload_sha256[64] = '\0';

	/* Sanitize basename for safe JSON embedding (strip paths, quotes, backslashes) */
	{
		const char *base_fn = fname;
		char clean[128];
		size_t ci = 0;

		for (i = 0; fname[i]; i++) {
			if (fname[i] == '/' || fname[i] == '\\')
				base_fn = fname + i + 1;
		}
		if (!base_fn[0])
			base_fn = "firmware.bin";
		for (i = 0; base_fn[i] && ci < sizeof(clean) - 1; i++) {
			unsigned char ch = (unsigned char)base_fn[i];

			if (ch < 0x20 || ch >= 0x7f || ch == '"' || ch == '\\')
				clean[ci++] = '_';
			else
				clean[ci++] = (char)ch;
		}
		clean[ci] = '\0';
		strlcpy(h->upload_name, clean, sizeof(h->upload_name));
	}
	h->upload_size = plen;
	h->has_upload = true;
	memset(&h->upload_combo, 0, sizeof(h->upload_combo));
	g7615_combo_inspect(base, plen, &h->upload_combo);

	if (c->upload_owner) {
		h->upload_busy = false;
		c->upload_owner = false;
	}

	printf("httpd: upload complete: name='%s' size=%u bytes @ 0x%08lx sha256=%s\n",
	       h->upload_name, h->upload_size, HTTPD_UPLOAD_ADDR, h->upload_sha256);

	{
		char ub_nm[36] = {0};
		if (g7615_nand_is_uboot_uimage(base, plen, ub_nm, sizeof(ub_nm))) {
			snprintf(jbuf, sizeof(jbuf),
				 "{\"ok\":true,\"mode\":\"ram-only\",\"name\":\"%s\","
				 "\"size\":%u,\"addr\":\"0x%08lx\",\"sha256\":\"%s\","
				 "\"kind\":\"UBOOT-UIMAGE\",\"bundle_valid\":false,\"desc\":\"%s\"}\n",
				 h->upload_name, h->upload_size, HTTPD_UPLOAD_ADDR, h->upload_sha256, ub_nm);
		} else if (h->upload_combo.valid || (plen >= 4 && !memcmp(base, G7615_COMBO_MAGIC, 4))) {
			snprintf(jbuf, sizeof(jbuf),
				 "{\"ok\":true,\"mode\":\"ram-only\",\"name\":\"%s\","
				 "\"size\":%u,\"addr\":\"0x%08lx\",\"sha256\":\"%s\","
				 "\"kind\":\"%s\",\"bundle_valid\":%s,\"err\":\"%s\",\"desc\":\"%s\","
				 "\"flags\":%u,\"kernel\":%u,\"rootfs\":%u,\"overlay\":%u}\n",
				 h->upload_name, h->upload_size, HTTPD_UPLOAD_ADDR, h->upload_sha256,
				 h->upload_combo.pkg_kind ? h->upload_combo.pkg_kind : "RAW",
				 h->upload_combo.valid ? "true" : "false",
				 h->upload_combo.err ? h->upload_combo.err : "unknown",
				 h->upload_combo.desc, h->upload_combo.flags,
				 h->upload_combo.kernel_len, h->upload_combo.rootfs_len,
				 h->upload_combo.overlay_len);
		} else {
			snprintf(jbuf, sizeof(jbuf),
				 "{\"ok\":true,\"mode\":\"ram-only\",\"name\":\"%s\","
				 "\"size\":%u,\"addr\":\"0x%08lx\",\"sha256\":\"%s\"}\n",
				 h->upload_name, h->upload_size, HTTPD_UPLOAD_ADDR, h->upload_sha256);
		}
	}
	conn_start_resp(h, c, "200 OK", "application/json", jbuf, strlen(jbuf), false);
}

static void handle_http_headers(struct httpd_ctx *h, struct tcp_conn *c,
				const u8 *extra, u32 extra_len)
{
	char method[16] = {0}, path[512] = {0};
	char *sp1, *sp2;
	u8 ipb[4];

	h->http_reqs++;
	sp1 = strchr(c->hdr_buf, ' ');
	if (sp1) {
		size_t ml = sp1 - c->hdr_buf;

		if (ml >= sizeof(method))
			ml = sizeof(method) - 1;
		memcpy(method, c->hdr_buf, ml);
		sp2 = strchr(sp1 + 1, ' ');
		if (sp2) {
			size_t pl = sp2 - (sp1 + 1);

			if (pl >= sizeof(path))
				pl = sizeof(path) - 1;
			memcpy(path, sp1 + 1, pl);
		}
	}

	printf("httpd: %s %s\n", method, path);

	if (!strcmp(method, "GET") && (!strcmp(path, "/") || !strcmp(path, "/index.html"))) {
		conn_start_resp(h, c, "200 OK", "text/html; charset=utf-8",
				(const char *)g_index_html_gz, SYZYGY_WEB_GZ_LEN, false);
		return;
	}

	if (!strcmp(method, "GET") && !strcmp(path, "/status")) {
		const struct g7615_nand_info *ni = g7615_nand_get_info();
		char up_json[768] = "null";
		struct g7615_bundle_info bi;
		char fl_json[256] = "null";
		char bm_json[576];
		struct g7615_bootmeta bm;
		struct g7615_bundle_info sa;
		char sbuf[2048];
		char phy_str[48];

		g7615_eth_get_lan1_phy_str(phy_str, sizeof(phy_str));

		memcpy(ipb, &h->my_ip, 4);
		if (h->has_upload) {
			char ub_nm[36] = {0};
			if (g7615_nand_is_uboot_uimage((const u8 *)HTTPD_UPLOAD_ADDR, h->upload_size, ub_nm, sizeof(ub_nm))) {
				snprintf(up_json, sizeof(up_json),
					 "{\"name\":\"%s\",\"size\":%u,\"addr\":\"0x%08lx\",\"sha256\":\"%s\","
					 "\"kind\":\"UBOOT-UIMAGE\",\"bundle_valid\":false,\"desc\":\"%s\"}",
					 h->upload_name, h->upload_size, HTTPD_UPLOAD_ADDR, h->upload_sha256, ub_nm);
			} else if (h->upload_combo.valid || (h->upload_size >= 4 &&
			    !memcmp((const u8 *)HTTPD_UPLOAD_ADDR, G7615_COMBO_MAGIC, 4))) {
				snprintf(up_json, sizeof(up_json),
					 "{\"name\":\"%s\",\"size\":%u,\"addr\":\"0x%08lx\",\"sha256\":\"%s\","
					 "\"kind\":\"%s\",\"bundle_valid\":%s,\"err\":\"%s\",\"desc\":\"%s\","
					 "\"flags\":%u,\"kernel\":%u,\"rootfs\":%u,\"overlay\":%u}",
					 h->upload_name, h->upload_size,
					 HTTPD_UPLOAD_ADDR, h->upload_sha256,
					 h->upload_combo.pkg_kind ? h->upload_combo.pkg_kind : "RAW",
					 h->upload_combo.valid ? "true" : "false",
					 h->upload_combo.err ? h->upload_combo.err : "unknown",
					 h->upload_combo.desc, h->upload_combo.flags,
					 h->upload_combo.kernel_len, h->upload_combo.rootfs_len,
					 h->upload_combo.overlay_len);
			} else {
				g7615_bundle_inspect((const u8 *)HTTPD_UPLOAD_ADDR, h->upload_size, &bi);
				snprintf(up_json, sizeof(up_json),
					 "{\"name\":\"%s\",\"size\":%u,\"addr\":\"0x%08lx\",\"sha256\":\"%s\","
					 "\"kind\":\"%s\",\"bundle_valid\":%s,\"desc\":\"%s\","
					 "\"kernel_gz\":%u,\"kernel_raw\":%u,\"dtb\":%u}",
					 h->upload_name, h->upload_size,
					 HTTPD_UPLOAD_ADDR, h->upload_sha256,
					 bi.kind, bi.valid ? "true" : "false", bi.desc,
					 bi.kernel_len, bi.kernel_raw_len, bi.dtb_len);
			}
		}
		if (ni && ni->ready) {
			char fstr[48];
			g7615_nand_fence_str(fstr, sizeof(fstr));
			snprintf(fl_json, sizeof(fl_json),
				 "{\"model\":\"%s\",\"id\":\"%02x:%02x:%02x\","
				 "\"size_mib\":%u,\"planes\":%u,\"oob\":%u,\"timing\":\"0x%08x\","
				 "\"guard\":\"%s\","
				 "\"uboot_slots\":\"0x%08x/0x%08x (2x%u KiB)\"}",
				 ni->model, ni->id[0], ni->id[1], ni->id[2],
				 ni->size_mib, ni->planes_per_lun, ni->oob_size, ni->spifc_timing, fstr,
				 SYZYGY_UBOOT_SLOT_A_OFF, SYZYGY_UBOOT_SLOT_B_OFF, SYZYGY_UBOOT_SLOT_MAX_LEN / 1024U);
		}
		g7615_bootmeta_read(&bm);
		g7615_slot_inspect(0, &sa);
		snprintf(bm_json, sizeof(bm_json),
			 "{\"seq\":%u,\"active_slot\":\"A\",\"force_httpd\":%u,"
			 "\"cfg_good_blks\":%u,\"zero_boot_writes\":true,\"last_err\":\"%s\","
			 "\"slot_a\":{\"valid\":%s,\"kind\":\"%s\",\"desc\":\"%s\",\"size\":%u}}",
			 bm.seq, bm.force_httpd, g7615_nand_cfg_good_blocks(), bm.last_err,
			 sa.valid ? "true" : "false", sa.kind, sa.desc, sa.total_len);
		snprintf(sbuf, sizeof(sbuf),
			 "{\"spec\":\"SOBS-" SYZYGY_SPEC_VERSION "\","
			 "\"uboot_version\":\"" SYZYGY_UBOOT_VERSION "\","
			 "\"board\":\"" SYZYGY_BOARD_MODEL "\","
			 "\"version\":\"%s\","
			 "\"layout\":\"%s\","
			 "\"boot_mode\":\"%s\","
			 "\"recovery_reason\":\"%s\","
			 "\"ip\":\"%u.%u.%u.%u\","
			 "\"http_reqs\":%u,\"arp\":%u,\"icmp\":%u,\"dhcp\":%u,"
			 "\"keys\":{\"reset\":\"%s\",\"wps\":\"%s\",\"wlan\":\"%s\"},"
			 "\"wps_led\":\"%s\",\"psci_ready\":%s,\"lan1_phy\":\"%s\",\"upload_max_mib\":192,"
			 "\"bootmeta\":%s,"
			 "\"flash\":%s,"
			 "\"last_upload\":%s}\n",
			 PLAIN_VERSION, g7615_nand_parts_active_name(), g7615_boot_mode_str(), g7615_recovery_reason_str(),
			 ipb[0], ipb[1], ipb[2], ipb[3],
			 h->http_reqs, h->arp_replies, h->icmp_replies, h->dhcp_replies,
			 httpd_gpio_get(G7615_GPIO_KEY_RESET) ? "up" : "PRESSED",
			 httpd_gpio_get(G7615_GPIO_KEY_WPS) ? "up" : "PRESSED",
			 httpd_gpio_get(G7615_GPIO_KEY_WLAN) ? "up" : "PRESSED",
			 httpd_gpio_get(G7615_GPIO_LED_WPS) ? "OFF" : "ON",
			 g7615_psci_is_ready() ? "true" : "false",
			 phy_str,
			 bm_json, fl_json, up_json);
		conn_start_resp(h, c, "200 OK", "application/json", sbuf, strlen(sbuf), false);
		return;
	}

	if (!strcmp(method, "GET") && !strcmp(path, "/flash")) {
		const struct g7615_nand_info *ni = g7615_nand_get_info();
		unsigned int cnt = 0, i;
		const struct g7615_nand_part *parts = g7615_nand_get_parts(&cnt);
		char fbuf[1600];
		int pos;

		{
			char fstr[48];
			g7615_nand_fence_str(fstr, sizeof(fstr));
			pos = snprintf(fbuf, sizeof(fbuf),
				       "{\"ok\":%s,\"mode\":\"syzygy-sobs-" SYZYGY_SPEC_VERSION "\",\"part_source\":\"%s\",\"part_seq\":%u,\"guard\":\"%s\","
				       "\"model\":\"%s\",\"id\":\"%02x:%02x:%02x\","
				       "\"size_mib\":%u,\"block_kib\":%u,\"page_b\":%u,"
				       "\"ecc\":\"%s\",\"timing\":\"0x%08x\",\"parts\":[",
				       (ni && ni->ready) ? "true" : "false",
				       g7615_nand_parts_is_custom() ? "custom-G76P" : "default",
				       g7615_nand_parts_seq(), fstr,
				       (ni && ni->ready) ? ni->model : "none",
				       ni ? ni->id[0] : 0, ni ? ni->id[1] : 0, ni ? ni->id[2] : 0,
				       ni ? ni->size_mib : 0,
				       ni ? ni->block_size / 1024 : 0,
				       ni ? ni->page_size : 0,
				       (ni && (ni->sr2 & BIT(4))) ? "ON" : "OFF",
				       ni ? ni->spifc_timing : 0);
		}
		for (i = 0; i < cnt && pos < (int)sizeof(fbuf) - 128; i++) {
			pos += snprintf(fbuf + pos, sizeof(fbuf) - pos,
					"%s{\"name\":\"%s\",\"off\":\"0x%08x\","
					"\"size\":%u,\"policy\":\"%s\"}",
					i ? "," : "",
					parts[i].name, parts[i].offset,
					parts[i].size, parts[i].policy);
		}
		pos += snprintf(fbuf + pos, sizeof(fbuf) - pos, "]}\n");
		conn_start_resp(h, c, "200 OK", "application/json", fbuf, pos, false);
		return;
	}

	if (!strcmp(method, "POST") && !strcmp(path, "/verify-boot")) {
		struct g7615_nand_hash_res r_boot, r_slot;
		char vbuf[768];
		int ret1, ret2;

		ret1 = g7615_nand_hash_range(0x00000000U, 0x00280000U, &r_boot);
		ret2 = g7615_nand_hash_range(0x001c0000U, 0x000c0000U, &r_slot);
		if (ret1 || ret2) {
			snprintf(vbuf, sizeof(vbuf),
				 "{\"ok\":false,\"err_boot\":%d,\"err_slot\":%d}\n",
				 ret1, ret2);
			conn_start_resp(h, c, "500 Internal Server Error",
					"application/json", vbuf, strlen(vbuf), false);
			return;
		}
		snprintf(vbuf, sizeof(vbuf),
			 "{\"ok\":true,\"mode\":\"fenced-m5\","
			 "\"boot_2_5m\":{\"off\":\"0x00000000\",\"size\":%u,\"ms\":%lu,"
			 "\"bad\":%u,\"ecc_c\":%u,\"ecc_u\":%u,\"sha256\":\"%s\"},"
			 "\"m5_slot_768k\":{\"off\":\"0x001c0000\",\"size\":%u,\"ms\":%lu,"
			 "\"all_ff\":%s,\"bad\":%u,\"sha256\":\"%s\"}}\n",
			 r_boot.length, r_boot.elapsed_ms, r_boot.bad_blocks,
			 r_boot.ecc_corrected, r_boot.ecc_uncorrectable, r_boot.sha256,
			 r_slot.length, r_slot.elapsed_ms, r_slot.all_ff ? "true" : "false",
			 r_slot.bad_blocks, r_slot.sha256);
		conn_start_resp(h, c, "200 OK", "application/json", vbuf, strlen(vbuf), false);
		return;
	}

	if (!strcmp(method, "POST") && !strcmp(path, "/boot-ram")) {
		struct g7615_bundle_info bi;
		char bbuf[320];

		if (!h->has_upload || h->upload_size < 64) {
			const char *err = "{\"ok\":false,\"error\":\"no bootable image uploaded in RAM\"}\n";

			conn_start_resp(h, c, "400 Bad Request", "application/json",
					err, strlen(err), false);
			return;
		}
		g7615_bundle_inspect((const u8 *)HTTPD_UPLOAD_ADDR, h->upload_size, &bi);
		if (!bi.valid) {
			snprintf(bbuf, sizeof(bbuf),
				 "{\"ok\":false,\"error\":\"not a bootable FIT/ZXBOOT/uImage/G76B image (%s: %s)\"}\n",
				 bi.kind, bi.err);
			conn_start_resp(h, c, "400 Bad Request", "application/json",
					bbuf, strlen(bbuf), false);
			return;
		}
		if (!g7615_psci_is_ready()) {
			const char *err = "{\"ok\":false,\"error\":\"PSCI SRAM runtime not verified\"}\n";

			conn_start_resp(h, c, "500 Internal Server Error", "application/json",
					err, strlen(err), false);
			return;
		}
		snprintf(bbuf, sizeof(bbuf),
			 "{\"ok\":true,\"msg\":\"Direct-booting %s from RAM (0 flash writes)...\","
			 "\"kernel_gz\":%u,\"kernel_raw\":%u,\"dtb\":%u}\n",
			 bi.desc, bi.kernel_len, bi.kernel_raw_len, bi.dtb_len);
		conn_start_resp(h, c, "200 OK", "application/json", bbuf, strlen(bbuf), false);
		c->boot_ram_after = true;
		h->do_boot_ram = true;
		h->boot_ram_at_ms = get_timer(0) + 300;
		return;
	}

		if (!strcmp(method, "GET") && !strcmp(path, "/nand-health")) {
		struct g7615_nand_health nh;
		const struct g7615_nand_info *ni = g7615_nand_get_info();
		unsigned int cnt = 0, i;
		const struct g7615_nand_part *parts = g7615_nand_get_parts(&cnt);
		char hbuf[3500];
		int pos;

		if (g7615_nand_health_scan(&nh)) {
			const char *err = "{\"ok\":false,\"error\":\"nand health scan failed\"}\n";
			conn_start_resp(h, c, "500 Internal Server Error", "application/json",
					err, strlen(err), false);
			return;
		}
		pos = snprintf(hbuf, sizeof(hbuf),
			       "{\"ok\":true,\"model\":\"%s\",\"id\":\"%02x:%02x:%02x\","
			       "\"sr1\":\"0x%02x\",\"sr2\":\"0x%02x\",\"sr3\":\"0x%02x\","
			       "\"verdict\":\"%s\",\"health_score\":%u,\"ms\":%lu,"
			       "\"total_blocks\":%u,\"good_blocks\":%u,\"bad_blocks\":%u,"
			       "\"used_blocks\":%u,\"erased_blocks\":%u,"
			       "\"ecc_clean\":%u,\"ecc_corrected\":%u,"
			       "\"ecc_high_wear\":%u,\"ecc_uncorrectable\":%u,\"bad_list\":[",
			       ni ? ni->model : "unknown",
			       ni ? ni->id[0] : 0, ni ? ni->id[1] : 0, ni ? ni->id[2] : 0,
			       ni ? ni->sr1 : 0, ni ? ni->sr2 : 0, ni ? ni->sr3 : 0,
			       nh.verdict, nh.health_score, nh.elapsed_ms,
			       nh.total_blocks, nh.good_blocks, nh.bad_blocks,
			       nh.used_blocks, nh.erased_blocks,
			       nh.ecc_clean, nh.ecc_corrected,
			       nh.ecc_high_wear, nh.ecc_uncorrectable);
		for (i = 0; i < nh.bad_blocks && i < G7615_HEALTH_BAD_LIST_MAX && pos < (int)sizeof(hbuf) - 256; i++)
			pos += snprintf(hbuf + pos, sizeof(hbuf) - pos, "%s{\"blk\":%u,\"off\":\"0x%08x\"}",
					i ? "," : "", nh.bad_list[i], nh.bad_list[i] * G7615_NAND_BLOCK_SIZE);
		pos += snprintf(hbuf + pos, sizeof(hbuf) - pos, "],\"parts\":[");
		for (i = 0; i < cnt && i < G7615_MAX_PARTS && pos < (int)sizeof(hbuf) - 128; i++)
			pos += snprintf(hbuf + pos, sizeof(hbuf) - pos, "%s{\"name\":\"%s\",\"bad\":%u}",
					i ? "," : "", parts[i].name, nh.part_bad[i]);
		pos += snprintf(hbuf + pos, sizeof(hbuf) - pos, "]}\n");
		conn_start_resp(h, c, "200 OK", "application/json", hbuf, pos, false);
		return;
	}

	if (!strcmp(method, "GET") && !strncmp(path, "/verify", 7) && path[7] != '-') {
		const char *q = strchr(path, '?');
		const char *tp = q ? strstr(q, "target=") : NULL;
		const char *op = q ? strstr(q, "off=") : NULL;
		const char *lp = q ? strstr(q, "len=") : NULL;
		char target[32] = {0};
		const char *mp = q ? strstr(q, "max=") : NULL;
		u32 voff = 0, vlen = 0, vmax = 0;
		struct g7615_nand_hash_res r;
		char vbuf[512];
		size_t k;

		if (tp) {
			const struct g7615_nand_part *pt;
			tp += 7;
			for (k = 0; tp[k] && tp[k] != '&' && k < sizeof(target) - 1; k++)
				target[k] = tp[k];
			pt = g7615_nand_find_part(target);
			if (!pt) {
				const char *err = "{\"ok\":false,\"error\":\"unknown partition\"}\n";
				conn_start_resp(h, c, "400 Bad Request", "application/json",
						err, strlen(err), false);
				return;
			}
			voff = pt->offset;
			vmax = pt->size;
			vlen = lp ? (u32)hextoul(lp + 4, NULL) : pt->size;
		} else if (op && lp) {
			voff = (u32)hextoul(op + 4, NULL);
			vlen = (u32)hextoul(lp + 4, NULL);
			vmax = mp ? (u32)hextoul(mp + 4, NULL) : (u32)(G7615_NAND_TOTAL_SIZE - voff);
		} else {
			const char *err = "{\"ok\":false,\"error\":\"specify target= or off=&len=\"}\n";
			conn_start_resp(h, c, "400 Bad Request", "application/json",
					err, strlen(err), false);
			return;
		}
		if (g7615_nand_hash_skip_bad(voff, vmax, vlen, &r)) {
			const char *err = "{\"ok\":false,\"error\":\"verify failed\"}\n";
			conn_start_resp(h, c, "500 Internal Server Error", "application/json",
					err, strlen(err), false);
			return;
		}
		snprintf(vbuf, sizeof(vbuf),
			 "{\"ok\":true,\"target\":\"%s\",\"off\":\"0x%08x\",\"len\":%u,"
			 "\"ms\":%lu,\"all_ff\":%s,\"bad\":%u,\"ecc_c\":%u,\"ecc_u\":%u,\"sha256\":\"%s\"}\n",
			 target[0] ? target : "custom", voff, r.length, r.elapsed_ms,
			 r.all_ff ? "true" : "false", r.bad_blocks,
			 r.ecc_corrected, r.ecc_uncorrectable, r.sha256);
		conn_start_resp(h, c, "200 OK", "application/json", vbuf, strlen(vbuf), false);
		return;
	}

	if (!strcmp(method, "POST") && !strncmp(path, "/flash-erase", 12)) {
		const char *q = strchr(path, '?');
		const char *tp = q ? strstr(q, "target=") : NULL;
		const char *op = q ? strstr(q, "off=") : NULL;
		const char *lp = q ? strstr(q, "len=") : NULL;
		const char *cp = q ? strstr(q, "confirm=ERASE") : NULL;
		char target[32] = {0};
		u32 eoff = 0, elen = 0;
		struct g7615_nand_erase_res er;
		char ebuf[384];
		size_t k;
		int ret;

		if (!cp) {
			const char *err = "{\"ok\":false,\"error\":\"confirm=ERASE required\"}\n";
			conn_start_resp(h, c, "400 Bad Request", "application/json",
					err, strlen(err), false);
			return;
		}
		if (tp) {
			const struct g7615_nand_part *pt;
			tp += 7;
			for (k = 0; tp[k] && tp[k] != '&' && k < sizeof(target) - 1; k++)
				target[k] = tp[k];
			pt = g7615_nand_find_writable_part(target);
			if (!pt) {
				snprintf(ebuf, sizeof(ebuf),
					 "{\"ok\":false,\"error\":\"FENCE_BLOCKED\",\"target\":\"%s\"}\n", target);
				conn_start_resp(h, c, "403 Forbidden", "application/json",
						ebuf, strlen(ebuf), false);
				return;
			}
			eoff = pt->offset;
			elen = pt->size;
		} else if (op && lp) {
			eoff = (u32)hextoul(op + 4, NULL);
			elen = (u32)hextoul(lp + 4, NULL);
		} else {
			const char *err = "{\"ok\":false,\"error\":\"specify target= or off=&len=\"}\n";
			conn_start_resp(h, c, "400 Bad Request", "application/json",
					err, strlen(err), false);
			return;
		}
		ret = g7615_nand_erase_range_fenced(eoff, elen, &er);
		if (ret) {
			snprintf(ebuf, sizeof(ebuf),
				 "{\"ok\":false,\"error\":\"%s\",\"err\":%d,\"fail_off\":\"0x%08x\"}\n",
				 (ret == -EROFS) ? "FENCE_BLOCKED" : "erase_failed", er.err, er.fail_off);
			conn_start_resp(h, c, (ret == -EROFS) ? "403 Forbidden" : "500 Internal Server Error",
					"application/json", ebuf, strlen(ebuf), false);
			return;
		}
		snprintf(ebuf, sizeof(ebuf),
			 "{\"ok\":true,\"target\":\"%s\",\"off\":\"0x%08x\",\"len\":%u,"
			 "\"blocks_erased\":%u,\"bad_skipped\":%u,\"bad_marked\":%u,\"ms\":%lu}\n",
			 target[0] ? target : "custom", er.offset, er.length,
			 er.blocks_erased, er.bad_skipped, er.bad_marked, er.elapsed_ms);
		conn_start_resp(h, c, "200 OK", "application/json", ebuf, strlen(ebuf), false);
		return;
	}

	if (!strcmp(method, "POST") && !strncmp(path, "/part-table", 11)) {
		const char *q = strchr(path, '?');
		const char *pp = q ? strstr(q, "preset=") : NULL;
		const char *sp = q ? strstr(q, "spec=") : NULL;
		bool save = q && (strstr(q, "save=1") != NULL);
		char pbuf[384], err_msg[96] = "invalid";
		int ret;

		if (pp) {
			char pre[32] = {0};
			size_t k;
			pp += 7;
			for (k = 0; pp[k] && pp[k] != '&' && k < sizeof(pre) - 1; k++)
				pre[k] = pp[k];
			ret = g7615_nand_parts_apply_preset(pre, save);
			snprintf(pbuf, sizeof(pbuf),
				 "{\"ok\":%s,\"preset\":\"%s\",\"saved\":%s,\"ret\":%d,\"seq\":%u}\n",
				 ret ? "false" : "true", pre, save ? "true" : "false",
				 ret, g7615_nand_parts_seq());
			conn_start_resp(h, c, ret ? ((ret == -EROFS) ? "403 Forbidden" : "400 Bad Request") : "200 OK",
					"application/json", pbuf, strlen(pbuf), false);
			return;
		}
		if (sp) {
			char spec[320] = {0};
			size_t k = 0;
			sp += 5;
			/* Basic URL-decode for %3A (:) and %2C (,) */
			while (*sp && *sp != '&' && k < sizeof(spec) - 1) {
				if (sp[0] == '%' && sp[1] && sp[2]) {
					char hx[3] = { sp[1], sp[2], 0 };
					spec[k++] = (char)hextoul(hx, NULL);
					sp += 3;
				} else {
					spec[k++] = *sp++;
				}
			}
			ret = g7615_nand_parts_apply_spec(spec, save, err_msg, sizeof(err_msg));
			snprintf(pbuf, sizeof(pbuf),
				 "{\"ok\":%s,\"saved\":%s,\"ret\":%d,\"seq\":%u,\"error\":\"%s\"}\n",
				 ret ? "false" : "true", save ? "true" : "false",
				 ret, g7615_nand_parts_seq(), ret ? err_msg : "");
			conn_start_resp(h, c, ret ? ((ret == -EROFS) ? "403 Forbidden" : "400 Bad Request") : "200 OK",
					"application/json", pbuf, strlen(pbuf), false);
			return;
		}
		{
			const char *err = "{\"ok\":false,\"error\":\"specify preset= or spec=\"}\n";
			conn_start_resp(h, c, "400 Bad Request", "application/json",
					err, strlen(err), false);
			return;
		}
	}

	if (!strcmp(method, "GET") && !strncmp(path, "/dump", 5)) {
		const char *q = strchr(path, '?');
		const char *tp = q ? strstr(q, "target=") : NULL;
		char target[32] = {0};
		u32 doff = 0, dlen = 0, dmax = 0, actual = 0, bad_sk = 0;
		const char *fname = "dump.bin";
		size_t k;
		int ret;

		if (tp) {
			tp += 7;
			for (k = 0; tp[k] && tp[k] != '&' && k < sizeof(target) - 1; k++)
				target[k] = tp[k];
		}
		if (!strcmp(target, "mtd1-uboot")) {
			doff = 0x00000000U; dlen = dmax = SYZYGY_MTD1_SIZE; fname = "g7615-mtd1-uboot-3m.bin";
		} else if (!strcmp(target, "mtd3-paramtag")) {
			doff = 0x00500000U; dlen = dmax = 0x00400000U; fname = "g7615-mtd3-paramtag-4m.bin";
		} else if (!strcmp(target, "mtd4-wlan")) {
			doff = 0x00700000U; dlen = dmax = 0x00600000U; fname = "g7615-wlan-cu-ct-6m.bin";
		} else if (!strcmp(target, "factory-13m")) {
			doff = 0x00000000U; dlen = dmax = SYZYGY_FENCE_MIN_OFF; fname = "g7615-factory-locked.bin";
		} else if (!strcmp(target, "m6-slot")) {
			doff = SYZYGY_UBOOT_SLOT_A_OFF; dlen = dmax = SYZYGY_UBOOT_REGION_SIZE; fname = "g7615-m6-uboot-slot.bin";
		} else if (target[0] && g7615_nand_find_part(target)) {
			const struct g7615_nand_part *pt = g7615_nand_find_part(target);
			doff = pt->offset;
			dmax = pt->size;
			dlen = (q && strstr(q, "len=")) ? (u32)hextoul(strstr(q, "len=") + 4, NULL) : pt->size;
			if (dlen > G7615_DUMP_MAX) dlen = G7615_DUMP_MAX;
			if (dlen > dmax) dlen = dmax;
			fname = "g7615-part-dump.bin";
		} else if (q && strstr(q, "off=") && strstr(q, "len=")) {
			doff = (u32)hextoul(strstr(q, "off=") + 4, NULL);
			dlen = (u32)hextoul(strstr(q, "len=") + 4, NULL);
			if (dlen == 0 || dlen > G7615_DUMP_MAX || (doff & (G7615_NAND_BLOCK_SIZE - 1)) || (u64)doff + dlen > 0x10000000ULL) {
				const char *err = "{\"ok\":false,\"error\":\"bad off/len (128KiB aligned, max 32MiB)\"}\n";
				conn_start_resp(h, c, "400 Bad Request", "application/json", err, strlen(err), false);
				return;
			}
			dmax = (u32)(G7615_NAND_TOTAL_SIZE - doff);
			fname = "g7615-raw-dump.bin";
		} else {
			const char *err = "{\"ok\":false,\"error\":\"unknown dump target\"}\n";

			conn_start_resp(h, c, "400 Bad Request", "application/json",
					err, strlen(err), false);
			return;
		}
		printf("httpd: reading Flash dump %s (0x%08x, req=%u max=%u)...\n",
		       target[0] ? target : "custom", doff, dlen, dmax);
		ret = g7615_nand_read_skip_bad_ex(doff, dmax, (u8 *)(G7615_DUMP_ADDR + 512UL),
						  dlen, &actual, &bad_sk);
		if (ret && !(ret == -ENOSPC && dlen == dmax && actual > 0)) {
			char ebuf[128];

			snprintf(ebuf, sizeof(ebuf), "{\"ok\":false,\"error\":\"nand read failed (%d)\"}\n", ret);
			conn_start_resp(h, c, "500 Internal Server Error", "application/json",
					ebuf, strlen(ebuf), false);
			return;
		}
		conn_start_bin_resp(h, c, fname, actual);
		return;
	}

		if (!strcmp(method, "POST") && !strncmp(path, "/boot-ctrl", 10)) {
		const char *q = strchr(path, '?');
		const char *ap = q ? strstr(q, "action=") : NULL;
		char act[24] = {0};
		char cbuf[256];
		size_t k;
		int ret;

		if (ap) {
			ap += 7;
			for (k = 0; ap[k] && ap[k] != '&' && k < sizeof(act) - 1; k++)
				act[k] = ap[k];
		}
		if (!strcmp(act, "boot") || !strcmp(act, "boot-a")) {
			struct g7615_bundle_info bi;

			g7615_slot_inspect(0, &bi);
			if (!bi.valid) {
				snprintf(cbuf, sizeof(cbuf),
					 "{\"ok\":false,\"error\":\"kernel slot invalid (%s:%s)\"}\n",
					 bi.kind, bi.err);
				conn_start_resp(h, c, "400 Bad Request", "application/json",
						cbuf, strlen(cbuf), false);
				return;
			}
			snprintf(cbuf, sizeof(cbuf),
				 "{\"ok\":true,\"msg\":\"Direct-booting Linux (%s)...\"}\n",
				 bi.desc);
			conn_start_resp(h, c, "200 OK", "application/json",
					cbuf, strlen(cbuf), false);
			h->do_boot_slot = 0;
			h->boot_slot_at_ms = get_timer(0) + 300;
			return;
		}
		if (!strcmp(act, "clear-fail")) {
			ret = g7615_bootmeta_clear_fail();
			snprintf(cbuf, sizeof(cbuf), "{\"ok\":%s,\"action\":\"clear-fail\",\"ret\":%d}\n",
				 ret ? "false" : "true", ret);
			conn_start_resp(h, c, "200 OK", "application/json", cbuf, strlen(cbuf), false);
			return;
		}
		if (!strcmp(act, "force-httpd")) {
			ret = g7615_bootmeta_set_force_httpd(1);
			snprintf(cbuf, sizeof(cbuf), "{\"ok\":%s,\"action\":\"force-httpd\",\"ret\":%d}\n",
				 ret ? "false" : "true", ret);
			conn_start_resp(h, c, "200 OK", "application/json", cbuf, strlen(cbuf), false);
			return;
		}
		snprintf(cbuf, sizeof(cbuf),
			 "{\"ok\":false,\"error\":\"unknown action\",\"allowed\":[\"boot\",\"force-httpd\"]}\n");
		conn_start_resp(h, c, "400 Bad Request", "application/json",
				cbuf, strlen(cbuf), false);
		return;
	}

	if (!strcmp(method, "POST") && !strncmp(path, "/set-ip", 7) &&
	    (path[7] == '\0' || path[7] == '?')) {
		const char *q = strchr(path, '?');
		const char *ipq = q ? strstr(q, "ip=") : NULL;
		char ip_str[20] = { 0 };
		u8 nip[4] = { 0 };
		struct g7615_uboot_upd_res ures;
		char uresp[384];
		size_t k;
		int oct, ret;

		if (ipq && (ipq == q + 1 || ipq[-1] == '&')) {
			ipq += 3;
			for (k = 0; k < sizeof(ip_str) - 1 && ipq[k] && ipq[k] != '&'; k++)
				ip_str[k] = ipq[k];
			ip_str[k] = '\0';
		}
		if (!ip_str[0]) {
			const char *err = "{\"ok\":false,\"error\":\"missing ip=192.168.<0..254>.1\"}\n";
			conn_start_resp(h, c, "400 Bad Request", "application/json", err, strlen(err), false);
			return;
		}
		{
			const char *p = ip_str;
			for (oct = 0; oct < 4; oct++) {
				unsigned long v = 0;
				int nd = 0;
				while (*p >= '0' && *p <= '9' && nd < 3) {
					v = v * 10 + (unsigned long)(*p++ - '0');
					nd++;
				}
				if (nd == 0 || v > 255 || (oct < 3 && *p != '.') || (oct == 3 && *p != '\0')) {
					const char *err = "{\"ok\":false,\"error\":\"invalid IPv4 syntax (want 192.168.<0..254>.1)\"}\n";
					conn_start_resp(h, c, "400 Bad Request", "application/json", err, strlen(err), false);
					return;
				}
				nip[oct] = (u8)v;
				if (oct < 3)
					p++;
			}
		}
		ret = g7615_nand_set_lan_ip(nip, &ures);
		if (ret) {
			snprintf(uresp, sizeof(uresp),
				 "{\"ok\":false,\"err\":%d,\"error\":\"%s\"}\n",
				 ret, ures.err_msg);
			conn_start_resp(h, c, ret == -EINVAL ? "400 Bad Request" : "500 Internal Server Error",
					"application/json", uresp, strlen(uresp), false);
			return;
		}
		memcpy(&h->pending_ip, nip, 4);
		h->do_switch_ip = true;
		h->switch_ip_at_ms = get_timer(0) + 450;
		snprintf(uresp, sizeof(uresp),
			 "{\"ok\":true,\"lan_ip\":\"192.168.%u.1\",\"live_switch_ms\":450,"
			 "\"slot_b_ok\":%s,\"slot_a_ok\":%s,\"data_crc32\":\"0x%08x\",\"ms\":%lu}\n",
			 nip[2], ures.slot_b_ok ? "true" : "false", ures.slot_a_ok ? "true" : "false",
			 ures.data_crc32, ures.elapsed_ms);
		conn_start_resp(h, c, "200 OK", "application/json", uresp, strlen(uresp), false);
		return;
	}

	if (!strcmp(method, "POST") && !strncmp(path, "/uboot-update", 13) && (path[13] == '\0' || path[13] == '?')) {
		const char *q = strchr(path, '?');
		const char *sp = q ? strstr(q, "slot=") : NULL;
		const char *cp = q ? strstr(q, "confirm=") : NULL;
		const char *ipq = q ? strstr(q, "ip=") : NULL;
		char slot_str[12] = "both", conf[16] = {0}, ip_str[20] = {0};
		u8 ov_ip[4] = {0};
		bool has_ov_ip = false;
		u32 smask = G7615_UBOOT_MASK_BOTH;
		struct g7615_uboot_upd_res ures;
		char uresp[512];
		size_t k;
		int ret;

		if (!h->has_upload || h->upload_size < 64) {
			const char *err = "{\"ok\":false,\"error\":\"no uImage uploaded in RAM\"}\n";
			conn_start_resp(h, c, "400 Bad Request", "application/json", err, strlen(err), false);
			return;
		}
		if (sp) {
			sp += 5;
			for (k = 0; k < sizeof(slot_str) - 1 && sp[k] && sp[k] != '&'; k++)
				slot_str[k] = sp[k];
			slot_str[k] = '\0';
		}
		if (cp) {
			cp += 8;
			for (k = 0; k < sizeof(conf) - 1 && cp[k] && cp[k] != '&'; k++)
				conf[k] = cp[k];
		}
		if (strlen(conf) < 8 || strncasecmp(conf, h->upload_sha256, 8) != 0) {
			snprintf(uresp, sizeof(uresp),
				 "{\"ok\":false,\"error\":\"confirm must match first 8 hex of SHA-256 (%.8s)\"}\n",
				 h->upload_sha256);
			conn_start_resp(h, c, "403 Forbidden", "application/json", uresp, strlen(uresp), false);
			return;
		}
		if (!strcmp(slot_str, "a"))
			smask = G7615_UBOOT_MASK_A;
		else if (!strcmp(slot_str, "b"))
			smask = G7615_UBOOT_MASK_B;
		else if (!strcmp(slot_str, "both"))
			smask = G7615_UBOOT_MASK_BOTH;
		else {
			const char *err = "{\"ok\":false,\"error\":\"slot must be a, b, or both\"}\n";
			conn_start_resp(h, c, "400 Bad Request", "application/json", err, strlen(err), false);
			return;
		}

		if (ipq) {
			/* Ensure ip= is at start of query or preceded by & (not e.g. chip=) */
			if (ipq == q + 1 || ipq[-1] == '&') {
				ipq += 3;
				for (k = 0; k < sizeof(ip_str) - 1 && ipq[k] && ipq[k] != '&'; k++)
					ip_str[k] = ipq[k];
				ip_str[k] = '\0';
			}
		}
		if (ip_str[0]) {
			const char *p = ip_str;
			int oct;
			for (oct = 0; oct < 4; oct++) {
				unsigned long v = 0;
				int nd = 0;
				while (*p >= '0' && *p <= '9' && nd < 3) {
					v = v * 10 + (unsigned long)(*p++ - '0');
					nd++;
				}
				if (nd == 0 || v > 255 || (oct < 3 && *p != '.') || (oct == 3 && *p != '\0')) {
					const char *err = "{\"ok\":false,\"error\":\"invalid ip format (want a.b.c.d)\"}\n";
					conn_start_resp(h, c, "400 Bad Request", "application/json", err, strlen(err), false);
					return;
				}
				ov_ip[oct] = (u8)v;
				if (oct < 3)
					p++;
			}
			has_ov_ip = true;
		}

		ret = g7615_nand_selfupdate_uboot(smask, (u8 *)HTTPD_UPLOAD_ADDR,
						  h->upload_size, has_ov_ip ? ov_ip : NULL, &ures);
		if (ret) {
			snprintf(uresp, sizeof(uresp),
				 "{\"ok\":false,\"err\":%d,\"error\":\"%s\",\"slot_b_ok\":%s,\"slot_a_ok\":%s}\n",
				 ret, ures.err_msg, ures.slot_b_ok ? "true" : "false",
				 ures.slot_a_ok ? "true" : "false");
			conn_start_resp(h, c, ret == -EINVAL ? "400 Bad Request" : "500 Internal Server Error",
					"application/json", uresp, strlen(uresp), false);
			return;
		}
		snprintf(uresp, sizeof(uresp),
			 "{\"ok\":true,\"slot\":\"%s\",\"slot_b_ok\":%s,\"slot_a_ok\":%s,"
			 "\"lan_ip\":\"%u.%u.%u.%u\",\"name\":\"%s\",\"bytes\":%u,\"data_crc32\":\"0x%08x\",\"ms\":%lu,\"sha256\":\"%s\"}\n",
			 slot_str, ures.slot_b_ok ? "true" : "false", ures.slot_a_ok ? "true" : "false",
			 ures.lan_ip[0], ures.lan_ip[1], ures.lan_ip[2], ures.lan_ip[3],
			 ures.image_name, ures.written_bytes, ures.data_crc32, ures.elapsed_ms, h->upload_sha256);
		conn_start_resp(h, c, "200 OK", "application/json", uresp, strlen(uresp), false);
		return;
	}

	if (!strcmp(method, "POST") && !strcmp(path, "/reboot")) {
		const char *msg = "{\"ok\":true,\"msg\":\"Rebooting G7615 V1...\"}\n";

		conn_start_resp(h, c, "200 OK", "application/json", msg, strlen(msg), true);
		return;
	}

	if (!strcmp(method, "POST") && !strncmp(path, "/flash-write", 12)) {
		const char *q = strchr(path, '?');
		const char *tp = q ? strstr(q, "target=") : NULL;
		const char *cp = q ? strstr(q, "confirm=") : NULL;
		char target[32] = {0};
		char conf[16] = {0};
		struct g7615_nand_write_res wres;
		char fresp[512];
		size_t k;
		int ret;

		if (tp) {
			tp += 7;
			for (k = 0; tp[k] && tp[k] != '&' && k < sizeof(target) - 1; k++)
				target[k] = tp[k];
		}
		if (cp) {
			cp += 8;
			for (k = 0; cp[k] && cp[k] != '&' && k < sizeof(conf) - 1; k++)
				conf[k] = cp[k];
		}
		const char *op = q ? strstr(q, "off=") : NULL;
		const char *mp = q ? strstr(q, "max=") : NULL;
		bool custom_off = (!target[0] && op && mp);
		u32 coff = custom_off ? (u32)hextoul(op + 4, NULL) : 0;
		u32 cmax = custom_off ? (u32)hextoul(mp + 4, NULL) : 0;

		if (!custom_off && !g7615_nand_find_writable_part(target)) {
			snprintf(fresp, sizeof(fresp),
				 "{\"ok\":false,\"error\":\"FENCE_BLOCKED\",\"target\":\"%s\"}\n", target);
			conn_start_resp(h, c, "403 Forbidden", "application/json",
					fresp, strlen(fresp), false);
			return;
		}
		if (!h->has_upload || h->upload_size == 0) {
			const char *err = "{\"ok\":false,\"error\":\"no uploaded image in RAM\"}\n";

			conn_start_resp(h, c, "400 Bad Request", "application/json",
					err, strlen(err), false);
			return;
		}
		if (strlen(conf) != 8 || strncasecmp(conf, h->upload_sha256, 8) != 0) {
			const char *err = "{\"ok\":false,\"error\":\"confirm sha256 prefix mismatch\"}\n";

			conn_start_resp(h, c, "400 Bad Request", "application/json",
					err, strlen(err), false);
			return;
		}
		/* Guardrail: refuse accidental U-Boot uImage flash into OS partition unless force=1 */
		if (!(q && strstr(q, "force=1")) &&
		    g7615_nand_is_uboot_uimage((const u8 *)HTTPD_UPLOAD_ADDR, h->upload_size, NULL, 0)) {
			const char *err = "{\"ok\":false,\"error\":\"UBOOT_UIMAGE_MISFLASH: use /uboot-update instead (or pass force=1)\"}\n";
			conn_start_resp(h, c, "400 Bad Request", "application/json", err, strlen(err), false);
			return;
		}
		/* Pre-flash sanity check for kernel: accept FIT / ZXBOOT / uImage / G76B (or any raw with force=1) */
		if (!custom_off && (!strcmp(target, "kernel") || !strcmp(target, "kernel-a") || !strcmp(target, "kernel-b")) &&
		    !(q && strstr(q, "force=1"))) {
			struct g7615_bundle_info bi;
			g7615_bundle_inspect((const u8 *)HTTPD_UPLOAD_ADDR, h->upload_size, &bi);
			if (!bi.valid) {
				snprintf(fresp, sizeof(fresp),
					 "{\"ok\":false,\"error\":\"unrecognized kernel (%s:%s); check force=1 to flash raw\"}\n",
					 bi.kind, bi.err ? bi.err : "unknown");
				conn_start_resp(h, c, "400 Bad Request", "application/json",
						fresp, strlen(fresp), false);
				return;
			}
		}
		if (!custom_off && !strcmp(target, "rootfs") && !(q && strstr(q, "force=1"))) {
			const u8 *b = (const u8 *)HTTPD_UPLOAD_ADDR;
			bool is_ubi = (h->upload_size >= 4 && b[0] == 'U' && b[1] == 'B' && b[2] == 'I' && b[3] == '#');
			bool is_sq  = (h->upload_size >= 4 && b[0] == 'h' && b[1] == 's' && b[2] == 'q' && b[3] == 's');
			if (!is_ubi && !is_sq) {
				const char *err = "{\"ok\":false,\"error\":\"rootfs needs UBI#/SquashFS; pass force=1 to override\"}\n";
				conn_start_resp(h, c, "400 Bad Request", "application/json", err, strlen(err), false);
				return;
			}
		}
		if (custom_off) {
			ret = g7615_nand_write_range_fenced(coff, cmax, (const u8 *)HTTPD_UPLOAD_ADDR,
							    h->upload_size, &wres);
		} else if (!strcmp(target, "ubi") && !(q && strstr(q, "force=1")) &&
			   h->upload_size >= 4 && !memcmp((const u8 *)HTTPD_UPLOAD_ADDR, "hsqs", 4)) {
			struct g7615_ubi_vol_spec uvols[2] = {
				{ "rootfs",      (const u8 *)HTTPD_UPLOAD_ADDR, h->upload_size, false },
				{ "rootfs_data", NULL,                          0,              true  },
			};
			ret = g7615_nand_write_ubi_fenced(target, uvols, 2, &wres);
		} else {
			ret = g7615_nand_write_part_fenced(target, (const u8 *)HTTPD_UPLOAD_ADDR,
							   h->upload_size, &wres);
		}
		if (ret) {
			snprintf(fresp, sizeof(fresp),
				 "{\"ok\":false,\"error\":\"%s\",\"target\":\"%s\",\"err\":%d,\"fail_off\":\"0x%08x\"}\n",
				 (ret == -EROFS) ? "FENCE_BLOCKED" : "flash_failed",
				 target[0] ? target : "custom", wres.err, wres.fail_off);
			conn_start_resp(h, c, (ret == -EROFS) ? "403 Forbidden" : "500 Internal Server Error",
					"application/json", fresp, strlen(fresp), false);
			return;
		}
		/* P2-2: Auto-activate freshly flashed kernel/ubi slot & reset fail counter */
		if (!custom_off && (!strcmp(target, "kernel") || !strcmp(target, "kernel-a") || !strcmp(target, "kernel-b") || !strcmp(target, "ubi"))) {
			struct g7615_bootmeta bm;
			g7615_bootmeta_read(&bm);
			bm.active_slot = !strcmp(target, "kernel-b") ? 1 : 0;
			bm.try_count = 0;
			bm.force_httpd = 0;
			bm.last_err[0] = '\0';
			g7615_bootmeta_write(&bm);
		}
		snprintf(fresp, sizeof(fresp),
			 "{\"ok\":true,\"target\":\"%s\",\"offset\":\"0x%08x\","
			 "\"written\":%u,\"blocks_erased\":%u,\"tail_erased\":%u,\"bad_skipped\":%u,\"bad_marked\":%u,"
			 "\"pages_verified\":%u,\"ms\":%lu,\"sha256\":\"%s\"}\n",
			 target[0] ? target : "custom", wres.offset, wres.written_bytes, wres.blocks_erased,
			 wres.tail_erased, wres.bad_skipped, wres.bad_marked, wres.pages_verified, wres.elapsed_ms,
			 h->upload_sha256);
		conn_start_resp(h, c, "200 OK", "application/json", fresp, strlen(fresp), false);
		return;
	}

	if (!strcmp(method, "POST") && !strncmp(path, "/flash-combo", 12) &&
	    (path[12] == '\0' || path[12] == '?')) {
		const char *q = strchr(path, '?');
		const char *cp = q ? strstr(q, "confirm=") : NULL;
		bool reset_data = (q && strstr(q, "reset_data=1"));
		char conf[16] = {0};
		struct g7615_combo_info ci;
		const struct g7615_nand_part *kpart = NULL, *rpart = NULL, *opart = NULL;
		struct g7615_nand_write_res w_root, w_kern, w_ovl;
		struct g7615_nand_erase_res e_ovl;
		const u8 *base = (const u8 *)HTTPD_UPLOAD_ADDR;
		const char *ovl_act = "preserved";
		ulong t0 = get_timer(0);
		char fresp[1024];
		size_t k;
		int ret;

		memset(&w_root, 0, sizeof(w_root));
		memset(&w_kern, 0, sizeof(w_kern));
		memset(&w_ovl, 0, sizeof(w_ovl));
		memset(&e_ovl, 0, sizeof(e_ovl));

		if (cp) {
			cp += 8;
			for (k = 0; cp[k] && cp[k] != '&' && k < sizeof(conf) - 1; k++)
				conf[k] = cp[k];
		}
		if (!h->has_upload || h->upload_size == 0) {
			const char *err = "{\"ok\":false,\"error\":\"no uploaded image in RAM\"}\n";
			conn_start_resp(h, c, "400 Bad Request", "application/json", err, strlen(err), false);
			return;
		}
		if (strlen(conf) != 8 || strncasecmp(conf, h->upload_sha256, 8) != 0) {
			const char *err = "{\"ok\":false,\"error\":\"confirm sha256 prefix mismatch\"}\n";
			conn_start_resp(h, c, "400 Bad Request", "application/json", err, strlen(err), false);
			return;
		}

		if (g7615_nand_is_uboot_uimage(base, h->upload_size, NULL, 0)) {
			const char *err = "{\"ok\":false,\"error\":\"UBOOT_UIMAGE_MISFLASH: uploaded file is a U-Boot uImage; use /uboot-update instead\"}\n";
			conn_start_resp(h, c, "400 Bad Request", "application/json", err, strlen(err), false);
			return;
		}
		/* Full re-verification before touching a single Flash block */
		g7615_combo_inspect(base, h->upload_size, &ci);
		if (!ci.valid) {
			snprintf(fresp, sizeof(fresp),
				 "{\"ok\":false,\"error\":\"unsupported firmware package: %s\"}\n",
				 ci.err ? ci.err : "unknown");
			conn_start_resp(h, c, "400 Bad Request", "application/json",
					fresp, strlen(fresp), false);
			return;
		}

		bool wrap_ubi = false;
		bool kern_in_ubi = false;

		/* Pre-flight partition existence & capacity checks (0 writes on failure) */
		if (ci.flags & G7615_COMBO_F_ROOTFS) {
			bool is_ubi_root = (ci.rootfs_len >= 4 && !memcmp(base + ci.rootfs_off, "UBI#", 4));
			bool is_sq_root  = (ci.rootfs_len >= 4 && !memcmp(base + ci.rootfs_off, "hsqs", 4));
			if (is_ubi_root)
				rpart = g7615_nand_find_writable_part("ubi");
			if (!rpart)
				rpart = g7615_nand_find_writable_part("rootfs");
			if (!rpart && is_sq_root) {
				rpart = g7615_nand_find_writable_part("ubi");
				if (rpart)
					wrap_ubi = true;
			}
			if (!rpart || (!wrap_ubi && ci.rootfs_len > rpart->size)) {
				const char *err = "{\"ok\":false,\"error\":\"rootfs/ubi partition missing or too small\"}\n";
				conn_start_resp(h, c, "400 Bad Request", "application/json", err, strlen(err), false);
				return;
			}
		}
		if (ci.flags & G7615_COMBO_F_KERNEL) {
			kpart = g7615_nand_find_writable_part("kernel");
			if (!kpart)
				kpart = g7615_nand_find_writable_part("kernel-a");
			if (!kpart && wrap_ubi && rpart) {
				/* Single-UBI preset (no separate kernel partition): embed kernel volume in UBI */
				kern_in_ubi = true;
			} else if (!kpart || ci.kernel_len > kpart->size) {
				const char *err = "{\"ok\":false,\"error\":\"kernel partition missing or too small (switch preset in Tab 3)\"}\n";
				conn_start_resp(h, c, "400 Bad Request", "application/json", err, strlen(err), false);
				return;
			}
		}
		if (wrap_ubi && rpart) {
			u32 pebs = 2U + ((ci.rootfs_len + 126975U) / 126976U) + 1U + 6U;
			if (kern_in_ubi)
				pebs += (ci.kernel_len + 126975U) / 126976U;
			if ((u64)pebs * G7615_NAND_BLOCK_SIZE > rpart->size) {
				const char *err = "{\"ok\":false,\"error\":\"ubi partition too small for wrapped UBI image\"}\n";
				conn_start_resp(h, c, "400 Bad Request", "application/json", err, strlen(err), false);
				return;
			}
		}
		opart = g7615_nand_find_writable_part("rootfs_data");
		if (reset_data && (ci.flags & G7615_COMBO_F_OVERLAY) && (!opart || ci.overlay_len > opart->size)) {
			const char *err = "{\"ok\":false,\"error\":\"rootfs_data partition missing or too small\"}\n";
			conn_start_resp(h, c, "400 Bad Request", "application/json", err, strlen(err), false);
			return;
		}

		printf("httpd: flash-combo start: desc='%s' flags=0x%x reset_data=%u wrap_ubi=%u kern_in_ubi=%u\n",
		       ci.desc, ci.flags, reset_data ? 1 : 0, wrap_ubi ? 1 : 0, kern_in_ubi ? 1 : 0);

		/* Step 1: rootfs (or streaming UBI-wrapped rootfs + rootfs_data [+ kernel]) */
		if (rpart) {
			if (wrap_ubi) {
				struct g7615_ubi_vol_spec uvols[3];
				u32 nvols = 0;

				if (kern_in_ubi) {
					uvols[nvols].name = "kernel";
					uvols[nvols].data = base + ci.kernel_off;
					uvols[nvols].len = ci.kernel_len;
					uvols[nvols].autoresize = false;
					nvols++;
				}
				uvols[nvols].name = "rootfs";
				uvols[nvols].data = base + ci.rootfs_off;
				uvols[nvols].len = ci.rootfs_len;
				uvols[nvols].autoresize = false;
				nvols++;

				uvols[nvols].name = "rootfs_data";
				uvols[nvols].data = NULL;
				uvols[nvols].len = 0;
				uvols[nvols].autoresize = true;
				nvols++;

				ovl_act = "ubi_rootfs_data_created";
				ret = g7615_nand_write_ubi_fenced(rpart->name, uvols, nvols, &w_root);
			} else {
				ret = g7615_nand_write_part_fenced(rpart->name, base + ci.rootfs_off,
								   ci.rootfs_len, &w_root);
			}
			if (ret) {
				snprintf(fresp, sizeof(fresp),
					 "{\"ok\":false,\"stage\":\"rootfs\",\"err\":%d,\"fail_off\":\"0x%08x\"}\n",
					 w_root.err ? w_root.err : ret, w_root.fail_off);
				conn_start_resp(h, c, (ret == -EROFS) ? "403 Forbidden" : "500 Internal Server Error",
						"application/json", fresp, strlen(fresp), false);
				return;
			}
		}

		/* Step 2: rootfs_data reset/overlay OR automatic cross-firmware foreign-UBI repair */
		if (opart && !wrap_ubi) {
			bool need_ovl = reset_data;

			if (!need_ovl && !g7615_nand_part_has_standalone_ubi_vol(opart->name, "rootfs_data")) {
				printf("httpd: rootfs_data has foreign/missing UBI (e.g. ZWRT->Syzygy) -> auto-repairing\n");
				need_ovl = true;
			}
			if (need_ovl) {
				if ((ci.flags & G7615_COMBO_F_OVERLAY) && ci.overlay_len <= opart->size) {
					ovl_act = reset_data ? "flashed" : "auto_repaired_flashed";
					ret = g7615_nand_write_part_fenced(opart->name, base + ci.overlay_off,
									   ci.overlay_len, &w_ovl);
				} else {
					struct g7615_ubi_vol_spec ovol[1] = {
						{ "rootfs_data", NULL, 0, true },
					};
					ovl_act = reset_data ? "ubi_formatted" : "auto_repaired_ubi";
					ret = g7615_nand_write_ubi_fenced(opart->name, ovol, 1, &w_ovl);
				}
				if (ret) {
					snprintf(fresp, sizeof(fresp),
						 "{\"ok\":false,\"stage\":\"rootfs_data\",\"err\":%d,\"fail_off\":\"0x%08x\"}\n",
						 ret, w_ovl.fail_off);
					conn_start_resp(h, c, (ret == -EROFS) ? "403 Forbidden" : "500 Internal Server Error",
							"application/json", fresp, strlen(fresp), false);
					return;
				}
			}
		}

		/* Step 3: kernel LAST + reset bootmeta fail counter */
		if (kpart) {
			ret = g7615_nand_write_part_fenced(kpart->name, base + ci.kernel_off,
							   ci.kernel_len, &w_kern);
			if (ret) {
				snprintf(fresp, sizeof(fresp),
					 "{\"ok\":false,\"stage\":\"kernel\",\"err\":%d,\"fail_off\":\"0x%08x\"}\n",
					 w_kern.err ? w_kern.err : ret, w_kern.fail_off);
				conn_start_resp(h, c, (ret == -EROFS) ? "403 Forbidden" : "500 Internal Server Error",
						"application/json", fresp, strlen(fresp), false);
				return;
			}
		}
		if (kpart || (rpart && !strcmp(rpart->name, "ubi"))) {
			struct g7615_bootmeta bm;
			g7615_bootmeta_read(&bm);
			bm.active_slot = 0;
			bm.try_count = 0;
			bm.force_httpd = 0;
			bm.last_err[0] = '\0';
			g7615_bootmeta_write(&bm);
		}

		printf("httpd: flash-combo DONE [%s] in %lu ms (rootfs=%uB kernel=%uB overlay=%s)\n",
		       ci.pkg_kind ? ci.pkg_kind : "PKG", get_timer(t0), w_root.written_bytes, w_kern.written_bytes, ovl_act);

		snprintf(fresp, sizeof(fresp),
			 "{\"ok\":true,\"mode\":\"%s\",\"desc\":\"%s\",\"flags\":%u,\"reset_data\":%s,"
			 "\"rootfs\":{\"part\":\"%s\",\"written\":%u,\"tail_erased\":%u,\"pages_verified\":%u,\"ms\":%lu},"
			 "\"overlay\":{\"action\":\"%s\",\"written\":%u,\"blocks_erased\":%u,\"ms\":%lu},"
			 "\"kernel\":{\"part\":\"%s\",\"written\":%u,\"pages_verified\":%u,\"ms\":%lu},"
			 "\"total_ms\":%lu,\"sha256\":\"%s\"}\n",
			 ci.pkg_kind ? ci.pkg_kind : "PKG", ci.desc, ci.flags, reset_data ? "true" : "false",
			 rpart ? rpart->name : "none", w_root.written_bytes, w_root.tail_erased, w_root.pages_verified, w_root.elapsed_ms,
			 ovl_act, w_ovl.written_bytes,
			 (w_ovl.blocks_erased + w_ovl.tail_erased) ? (w_ovl.blocks_erased + w_ovl.tail_erased) : e_ovl.blocks_erased,
			 w_ovl.elapsed_ms ? w_ovl.elapsed_ms : e_ovl.elapsed_ms,
			 kpart ? kpart->name : "none", w_kern.written_bytes, w_kern.pages_verified, w_kern.elapsed_ms,
			 get_timer(t0), h->upload_sha256);
		conn_start_resp(h, c, "200 OK", "application/json", fresp, strlen(fresp), false);
		return;
	}

	if (!strcmp(method, "POST") && !strcmp(path, "/upload")) {
		const char *cl = find_ci(c->hdr_buf, "content-length:");
		const char *bd = find_ci(c->hdr_buf, "boundary=");
		const char *ex = find_ci(c->hdr_buf, "expect: 100-continue");

		if (h->upload_busy) {
			const char *err = "{\"ok\":false,\"error\":\"upload busy\"}\n";

			conn_start_resp(h, c, "409 Conflict", "application/json",
					err, strlen(err), false);
			return;
		}
		if (!cl) {
			const char *err = "{\"ok\":false,\"error\":\"missing Content-Length\"}\n";

			conn_start_resp(h, c, "400 Bad Request", "application/json",
					err, strlen(err), false);
			return;
		}
		cl += 15;
		while (*cl == ' ' || *cl == '\t')
			cl++;
		{
			ulong cl_val = simple_strtoul(cl, NULL, 10);

			if (cl_val == 0 || cl_val > HTTPD_UPLOAD_MAX) {
				const char *err = "{\"ok\":false,\"error\":\"invalid size (max 192 MiB)\"}\n";

				conn_start_resp(h, c, "413 Payload Too Large", "application/json",
						err, strlen(err), false);
				return;
			}
			c->content_len = (u32)cl_val;
		}

		c->boundary[0] = '\0';
		if (bd) {
			size_t k = 0;

			bd += 9;
			if (*bd == '"')
				bd++;
			while (bd[k] && bd[k] != '\r' && bd[k] != '\n' &&
			       bd[k] != ';' && bd[k] != '"' && k < sizeof(c->boundary) - 1) {
				c->boundary[k] = bd[k];
				k++;
			}
			c->boundary[k] = '\0';
		}

		c->is_upload = true;
		c->upload_owner = true;
		h->upload_busy = true;
		c->body_rcvd = 0;

		if (ex) {
			static const char cont[] = "HTTP/1.1 100 Continue\r\n\r\n";

			tcp_send_seg(h, c->peer_mac, c->peer_ip, c->peer_port,
				     c->snd_nxt, c->rcv_nxt, TCP_ACK | TCP_PSH,
				     (const u8 *)cont, sizeof(cont) - 1);
			c->snd_nxt += sizeof(cont) - 1;
			c->snd_una = c->snd_nxt;
			c->last_tx_ms = get_timer(0);
			c->unacked_rx = 0;
		}

		if (extra_len) {
			u32 take = extra_len;

			if (take > c->content_len)
				take = c->content_len;
			memcpy((u8 *)HTTPD_UPLOAD_ADDR, extra, take);
			c->body_rcvd = take;
		}
		if (c->body_rcvd >= c->content_len)
			finish_upload(h, c);
		return;
	}

	{
		const char *nf = "Not Found\n";

		conn_start_resp(h, c, "404 Not Found", "text/plain", nf, strlen(nf), false);
	}
}

static void handle_tcp_payload(struct httpd_ctx *h, struct tcp_conn *c,
			       const u8 *data, u32 dlen)
{
	if (!c->hdr_done) {
		u32 space = sizeof(c->hdr_buf) - 1 - c->hdr_len;
		u32 copy = dlen < space ? dlen : space;
		u32 prev_len = c->hdr_len;
		char *end;

		memcpy(c->hdr_buf + c->hdr_len, data, copy);
		c->hdr_len += copy;
		c->hdr_buf[c->hdr_len] = '\0';

		end = strstr(c->hdr_buf, "\r\n\r\n");
		if (end) {
			u32 hdr_total = (u32)(end - c->hdr_buf) + 4;
			u32 used_from_this = (hdr_total > prev_len) ? (hdr_total - prev_len) : 0;
			const u8 *extra = data + used_from_this;
			u32 extra_len = (dlen > used_from_this) ? (dlen - used_from_this) : 0;

			c->hdr_done = true;
			/* ACK HTTP request immediately BEFORE long synchronous NAND ops (prevents ~19s TCP RTO RST) */
			tcp_send_seg(h, c->peer_mac, c->peer_ip, c->peer_port,
				     c->snd_nxt, c->rcv_nxt, TCP_ACK, NULL, 0);
			c->unacked_rx = 0;
			handle_http_headers(h, c, extra, extra_len);
			c->last_rx_ms = get_timer(0);
		}
		return;
	}

	if (c->is_upload && c->body_rcvd < c->content_len) {
		u32 remain = c->content_len - c->body_rcvd;
		u32 take = dlen < remain ? dlen : remain;

		memcpy((u8 *)(HTTPD_UPLOAD_ADDR + c->body_rcvd), data, take);
		c->body_rcvd += take;
		if (c->body_rcvd >= c->content_len)
			finish_upload(h, c);
	}
}

/* ==================== TCP Packet Dispatcher ==================== */
static void httpd_handle_tcp(struct httpd_ctx *h, const u8 *pkt,
			     u32 ip_hdr_len, u32 ip_total_len)
{
	const u8 *tcp = pkt + 14 + ip_hdr_len;
	u32 tcp_total = ip_total_len - ip_hdr_len;
	u32 tcp_hdr_len, dlen;
	u16 sport, dport;
	u32 seq, ack, peer_ip;
	u8 flags;
	struct tcp_conn *c = NULL;
	int i;

	if (tcp_total < 20)
		return;
	sport = rd16_be(tcp + 0);
	dport = rd16_be(tcp + 2);
	if (dport != HTTPD_PORT)
		return;

	tcp_hdr_len = ((tcp[12] >> 4) & 0xf) * 4;
	if (tcp_hdr_len < 20 || tcp_hdr_len > tcp_total)
		return;
	dlen = tcp_total - tcp_hdr_len;
	seq = rd32_be(tcp + 4);
	ack = rd32_be(tcp + 8);
	flags = tcp[13];
	memcpy(&peer_ip, pkt + 26, 4);

	/* Find existing connection */
	for (i = 0; i < HTTPD_MAX_CONNS; i++) {
		if (h->conns[i].state != TCP_CLOSED &&
		    h->conns[i].peer_ip == peer_ip &&
		    h->conns[i].peer_port == sport) {
			c = &h->conns[i];
			break;
		}
	}

	if (flags & TCP_RST) {
		if (c)
			conn_close(h, c, "rst");
		return;
	}

	if (!c) {
		if (!(flags & TCP_SYN) || (flags & TCP_ACK))
			return;
		/* Allocate free slot, else LRU non-upload slot (prefer TCP_FIN_WAIT first) */
		for (i = 0; i < HTTPD_MAX_CONNS; i++) {
			if (h->conns[i].state == TCP_CLOSED) {
				c = &h->conns[i];
				break;
			}
		}
		if (!c) {
			ulong best_age = 0;
			bool best_fin = false;
			ulong now_ms = get_timer(0);

			for (i = 0; i < HTTPD_MAX_CONNS; i++) {
				struct tcp_conn *cand = &h->conns[i];
				bool is_fin;
				ulong age;

				if (cand->upload_owner)
					continue;
				is_fin = (cand->state == TCP_FIN_WAIT);
				age = (now_ms >= cand->last_rx_ms) ? (now_ms - cand->last_rx_ms) : 0;
				if (!c || (is_fin && !best_fin) ||
				    (is_fin == best_fin && age >= best_age)) {
					c = cand;
					best_fin = is_fin;
					best_age = age;
				}
			}
		}
		if (!c)
			return;

		memset(c, 0, sizeof(*c));
		c->state = TCP_SYN_RCVD;
		memcpy(c->peer_mac, pkt + 6, 6);
		c->peer_ip = peer_ip;
		c->peer_port = sport;
		c->rcv_nxt = seq + 1;
		c->snd_una = 0x10000000U + (h->iss++ * 65536U);
		c->snd_nxt = c->snd_una + 1;
		c->last_rx_ms = get_timer(0);
		c->last_tx_ms = c->last_rx_ms;
		tcp_send_seg(h, c->peer_mac, c->peer_ip, c->peer_port,
			     c->snd_una, c->rcv_nxt, TCP_SYN | TCP_ACK, NULL, 0);
		return;
	}

	c->last_rx_ms = get_timer(0);

	/* Handle duplicate SYN while in SYN_RCVD */
	if (c->state == TCP_SYN_RCVD && (flags & TCP_SYN)) {
		tcp_send_seg(h, c->peer_mac, c->peer_ip, c->peer_port,
			     c->snd_una, c->rcv_nxt, TCP_SYN | TCP_ACK, NULL, 0);
		return;
	}

	/* Process ACK */
	if (flags & TCP_ACK) {
		if (c->state == TCP_SYN_RCVD) {
			if (ack == c->snd_nxt) {
				c->snd_una = ack;
				c->state = TCP_ESTABLISHED;
			}
		} else if (c->state == TCP_ESTABLISHED || c->state == TCP_FIN_WAIT) {
			s32 adv = (s32)(ack - c->snd_una);

			if (adv > 0) {
				c->snd_una = ack;
				if (c->tx_ptr) {
					c->tx_acked += (u32)adv;
					if (c->tx_acked > c->tx_len)
						c->tx_acked = c->tx_len;
				}
			}
			if (c->state == TCP_FIN_WAIT && c->snd_una == c->snd_nxt) {
				bool rb = c->reboot_after;

				conn_close(h, c, "fin_acked");
				if (rb) {
					h->do_reboot = true;
					h->reboot_at_ms = get_timer(0) + 150;
				}
				return;
			}
		}
	}

	/* Process incoming payload */
	{
		u32 orig_seq_end = seq + dlen;

		if (c->state == TCP_ESTABLISHED && dlen > 0) {
			const u8 *data = tcp + tcp_hdr_len;
			s32 diff = (s32)(seq - c->rcv_nxt);

			if (diff <= 0) {
				u32 skip = (u32)(-diff);

				if (skip < dlen) {
					data += skip;
					dlen -= skip;
					c->rcv_nxt += dlen;
					c->unacked_rx++;
					handle_tcp_payload(h, c, data, dlen);
					/* ACK immediately on PSH, non-upload, or every 2 segments */
					if (c->state == TCP_ESTABLISHED && !c->tx_ptr &&
					    ((flags & TCP_PSH) || !c->is_upload || c->unacked_rx >= 2)) {
						tcp_send_seg(h, c->peer_mac, c->peer_ip, c->peer_port,
							     c->snd_nxt, c->rcv_nxt, TCP_ACK, NULL, 0);
						c->unacked_rx = 0;
					}
				} else if (!c->tx_ptr) {
					/* Pure duplicate / retransmitted old segment: ACK immediately */
					tcp_send_seg(h, c->peer_mac, c->peer_ip, c->peer_port,
						     c->snd_nxt, c->rcv_nxt, TCP_ACK, NULL, 0);
					c->unacked_rx = 0;
				}
			} else {
				/* Out-of-order segment: send immediate dup-ACK for fast retransmit */
				tcp_send_seg(h, c->peer_mac, c->peer_ip, c->peer_port,
					     c->snd_nxt, c->rcv_nxt, TCP_ACK, NULL, 0);
				c->unacked_rx = 0;
			}
		}

		/* Pump any queued HTTP response segments */
		if (c->state == TCP_ESTABLISHED && c->tx_ptr)
			conn_pump_tx(h, c);

		/* Process peer FIN */
		if (flags & TCP_FIN) {
			if (orig_seq_end == c->rcv_nxt)
				c->rcv_nxt++;
			if (c->state == TCP_FIN_WAIT) {
				bool rb = c->reboot_after;

				tcp_send_seg(h, c->peer_mac, c->peer_ip, c->peer_port,
					     c->snd_nxt, c->rcv_nxt, TCP_ACK, NULL, 0);
				conn_close(h, c, "fin_wait");
				if (rb) {
					h->do_reboot = true;
					h->reboot_at_ms = get_timer(0) + 150;
				}
			} else if (c->state == TCP_ESTABLISHED) {
				tcp_send_seg(h, c->peer_mac, c->peer_ip, c->peer_port,
					     c->snd_nxt, c->rcv_nxt, TCP_FIN | TCP_ACK, NULL, 0);
				conn_close(h, c, "peer_fin");
			}
		}
	}
}

static void httpd_handle_frame(struct httpd_ctx *h, const u8 *pkt, int len)
{
	u16 etype;

	if (len < 14)
		return;
	etype = rd16_be(pkt + 12);

	if (etype == 0x0806) {
		httpd_handle_arp(h, pkt, len);
		return;
	}
	if (etype == 0x0800 && len >= 34) {
		u32 ihl = (pkt[14] & 0x0f) * 4;
		u32 ip_total = rd16_be(pkt + 16);
		u32 dst_ip;

		if ((pkt[14] >> 4) != 4 || ihl < 20 || ip_total < ihl ||
		    14 + ip_total > (u32)len)
			return;
		memcpy(&dst_ip, pkt + 30, 4);

		if (pkt[23] == 17 && (dst_ip == 0xffffffffU || dst_ip == h->my_ip)) {
			httpd_handle_dhcp(h, pkt, ihl, ip_total);
			return;
		}
		if (dst_ip != h->my_ip)
			return;

		if (pkt[23] == 1)
			httpd_handle_icmp(h, pkt, len, ihl, ip_total);
		else if (pkt[23] == 6)
			httpd_handle_tcp(h, pkt, ihl, ip_total);
	}
}

/* ==================== CLI Command: httpd [timeout_sec] ==================== */
static int do_httpd(struct cmd_tbl *cmdtp, int flag, int argc,
		    char *const argv[])
{
	struct httpd_ctx *h = &g_httpd;
	const struct eth_ops *ops;
	const char *ip_str;
	struct in_addr ip;
	ulong timeout_ms = 0;
	ulong start_ms, last_led_ms, last_link_ms;
	bool led_on = false;
	u8 ipb[4];
	int ret;

	if (argc >= 2)
		timeout_ms = simple_strtoul(argv[1], NULL, 10) * 1000UL;

	memset(h, 0, sizeof(*h));
	h->iss = (u32)get_timer(0) ^ 0x5a17c301U;
	h->do_boot_slot = -1;

	eth_set_current();
	h->eth_dev = eth_get_dev();
	if (!h->eth_dev) {
		printf("httpd: no ethernet device found\n");
		return CMD_RET_FAILURE;
	}
	ret = eth_init();
	if (ret) {
		printf("httpd: eth_init failed (%d)\n", ret);
		return CMD_RET_FAILURE;
	}
	ops = eth_get_ops(h->eth_dev);
	memcpy(h->my_mac, eth_get_ethaddr(), 6);

	ip_str = env_get("ipaddr");
	if (!ip_str || !ip_str[0])
		ip_str = "192.168.113.1";
	ip = string_to_ip(ip_str);
	h->my_ip = ip.s_addr;
	memcpy(ipb, &h->my_ip, 4);

	printf("G7615 V1 Web Recovery (`httpd`) listening on http://%u.%u.%u.%u:%u\n",
	       ipb[0], ipb[1], ipb[2], ipb[3], HTTPD_PORT);
	printf("  Upload buffer: 0x%08lx (max 192 MiB, pure RAM | dump scratch 0x89000000)\n",
	       HTTPD_UPLOAD_ADDR);
	if (timeout_ms)
		printf("  Timeout: %lu s (press Ctrl-C to stop early)\n", timeout_ms / 1000);
	else
		printf("  Press Ctrl-C to exit back to U-Boot prompt\n");

	start_ms = get_timer(0);
	last_led_ms = start_ms;
	last_link_ms = start_ms;

	while (1) {
		uchar *pkt = NULL;
		int plen, i;
		ulong now;

		/* Drain up to 64 frames per loop iteration for fast upload throughput */
		for (i = 0; i < 64; i++) {
			plen = ops->recv(h->eth_dev, 0, &pkt);
			if (plen <= 0)
				break;
			httpd_handle_frame(h, pkt, plen);
			if (ops->free_pkt)
				ops->free_pkt(h->eth_dev, pkt, plen);
		}

		/* Sample clock AFTER RX burst so last_rx_ms/last_tx_ms can never exceed now */
		now = get_timer(0);

		/* Periodic delayed-ACK flush & TX retransmit / idle timeout */
		for (i = 0; i < HTTPD_MAX_CONNS; i++) {
			struct tcp_conn *c = &h->conns[i];

			if (c->state == TCP_CLOSED)
				continue;
			if (c->unacked_rx && (long)(now - c->last_rx_ms) >= 10) {
				tcp_send_seg(h, c->peer_mac, c->peer_ip, c->peer_port,
					     c->snd_nxt, c->rcv_nxt, TCP_ACK, NULL, 0);
				c->unacked_rx = 0;
			}
			if (c->tx_ptr &&
			    (c->tx_acked < c->tx_sent ||
			     (c->state == TCP_FIN_WAIT && c->snd_una != c->snd_nxt)) &&
			    (long)(now - c->last_tx_ms) >= 250) {
				if (c->tx_acked >= c->tx_len) {
					/* Data already ACKed, only FIN was lost: retransmit bare FIN|ACK */
					tcp_send_seg(h, c->peer_mac, c->peer_ip, c->peer_port,
						     c->snd_una, c->rcv_nxt,
						     TCP_FIN | TCP_ACK, NULL, 0);
					c->last_tx_ms = now;
				} else {
					/* Retransmit from snd_una */
					c->tx_sent = c->tx_acked;
					c->snd_nxt = c->snd_una;
					if (c->state == TCP_FIN_WAIT)
						c->state = TCP_ESTABLISHED;
					conn_pump_tx(h, c);
				}
			}
			if ((long)(now - c->last_rx_ms) >= ((c->tx_ptr || c->is_upload) ? 45000L : 15000L))
				conn_close(h, c, "idle_timeout");
		}

		/* Hot-plug poll all 4 LAN ports + WDT kick every 1s when idle */
		if ((long)(now - last_link_ms) >= 1000) {
			g7615_wdt_kick();
			if (!h->upload_busy)
				zx_eth_poll_links();
			last_link_ms = now;
		}

		/* Blink WPS green LED: 100ms during upload, 500ms idle */
		if ((now - last_led_ms) >= (h->upload_busy ? 100UL : 500UL)) {
			led_on = !led_on;
			httpd_gpio_set_led(G7615_GPIO_LED_WPS, led_on);
			last_led_ms = now;
		}

		if (h->do_boot_slot >= 0 && now >= h->boot_slot_at_ms) {
			u8 slot = (u8)h->do_boot_slot;
			printf("httpd: Flash Slot %c Direct-Boot requested via Web UI!\n", slot ? 'B' : 'A');
			h->do_boot_slot = -1;
			httpd_gpio_set_led(G7615_GPIO_LED_WPS, false);
			g7615_boot_slot(slot);
			printf("httpd: Flash Slot %c boot failed; staying in Web Recovery!\n", slot ? 'B' : 'A');
		}

		if (h->do_boot_ram && now >= h->boot_ram_at_ms) {
			printf("httpd: Pure-RAM Direct-Boot requested via Web UI!\n");
			h->do_boot_ram = false;
			httpd_gpio_set_led(G7615_GPIO_LED_WPS, false);
			g7615_boot_bundle_ram((const u8 *)HTTPD_UPLOAD_ADDR, h->upload_size);
			printf("httpd: direct-boot returned error; staying in Web Recovery!\n");
		}

		if (h->do_switch_ip && (long)(now - h->switch_ip_at_ms) >= 0) {
			u8 nb[4];
			h->do_switch_ip = false;
			h->my_ip = h->pending_ip;
			memcpy(nb, &h->my_ip, 4);
			memset(h->conns, 0, sizeof(h->conns));
			h->upload_busy = false;
			httpd_send_garp(h);
			printf("httpd: LIVE LAN IP switched -> http://%u.%u.%u.%u:%u (DHCP %u.%u.%u.108)\n",
			       nb[0], nb[1], nb[2], nb[3], HTTPD_PORT, nb[0], nb[1], nb[2]);
		}

		if (h->do_reboot && now >= h->reboot_at_ms) {
			printf("httpd: reboot requested via Web UI\n");
			httpd_gpio_set_led(G7615_GPIO_LED_WPS, false);
			mdelay(50);
			reset_cpu();
		}

		if (timeout_ms && (now - start_ms) >= timeout_ms) {
			printf("httpd: timeout reached (http=%u arp=%u icmp=%u dhcp=%u)\n",
			       h->http_reqs, h->arp_replies, h->icmp_replies, h->dhcp_replies);
			break;
		}

		if (ctrlc()) {
			printf("httpd: stopped by Ctrl-C (http=%u arp=%u icmp=%u dhcp=%u)\n",
			       h->http_reqs, h->arp_replies, h->icmp_replies, h->dhcp_replies);
			break;
		}
	}

	httpd_gpio_set_led(G7615_GPIO_LED_WPS, false);
	return 0;
}

U_BOOT_CMD(
	httpd, 2, 0, do_httpd,
	"start G7615 V1 Web Recovery HTTP server (pure RAM)",
	"[timeout_sec] - listen on http://<ipaddr>:80 (default: forever)"
);
