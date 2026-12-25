/*-
 * Copyright (c) 2026 Bram Ton
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

/*
 * readtest - exercise the libatt ATT library against a BLE peer.
 *
 * Primary services are discovered three independent ways and compared:
 *   1. att_read_by_group_type(GATT_SERVICE_PRIMARY)
 *   2. att_find_info over the whole attribute range, filtered by UUID
 *   3. att_find_by_type_value for each service UUID
 * Characteristic values are read with att_read (supplemented by
 * att_read_blob for long values) and cross-checked with
 * att_read_multi_var and att_read_multi.
 *
 * The write functions are only exercised when explicitly requested:
 *   -w handle:hexdata  att_write + att_write_cmd
 *   -p handle:hexdata  att_prepare_write + att_execute_write(cancel)
 *
 * Build (from this directory, without installing the library):
 *   cc -I. -o readtest readtest.c att.c -lbluetooth
 */

#include <sys/param.h>
#include <sys/socket.h>

#include <bluetooth.h>
#include <endian.h>
#include <err.h>
#include <errno.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <uuid.h>

#include "att.h"
#include "gatt.h"

#define GATT_CHARACTERISTIC 0x2803

#define MAX_SERVICES 32
#define MAX_CHARACTERISTICS 64
#define MAX_VALUES 64
#define VALUE_LEN_MAX 512
#define HEXDUMP_LEN 32

#ifndef nitems
#define nitems(x) (sizeof(x) / sizeof((x)[0]))
#endif
#ifndef MIN
#define MIN(a, b) ((a) < (b) ? (a) : (b))
#endif

/* Bluetooth Base UUID 00000000-0000-1000-8000-00805F9B34FB */
static const uuid_t BT_BASE_UUID = {
	.time_low = 0x00000000,
	.time_mid = 0x0000,
	.time_hi_and_version = 0x1000,
	.clock_seq_hi_and_reserved = 0x80,
	.clock_seq_low = 0x00,
	.node = { 0x00, 0x80, 0x5f, 0x9b, 0x34, 0xfb }
};

struct service {
	uint16_t handle;	/* declaration handle */
	uint16_t end;		/* group end handle */
	uuid_t uuid;
};

struct characteristic {
	uint16_t decl;		/* declaration handle */
	uint8_t props;
	uint16_t value;		/* value handle, 0 if none */
	uuid_t uuid;
};

struct value {
	uint16_t handle;
	uint8_t buf[VALUE_LEN_MAX];
	size_t len;
};

static struct value values[MAX_VALUES];
static size_t nvalues;
static int failures;

static bool
uuid_is16(const uuid_t *u)
{
	return (u->time_low <= 0xffff && u->time_mid == 0 &&
	    u->time_hi_and_version == 0x1000 &&
	    memcmp(&u->clock_seq_hi_and_reserved,
	    &BT_BASE_UUID.clock_seq_hi_and_reserved, 8) == 0);
}

static uuid_t
uuid16(uint16_t v)
{
	uuid_t u = BT_BASE_UUID;

	u.time_low = v;
	return (u);
}

/* uuid_t to little-endian wire format, as used in attribute values. */
static size_t
uuid_to_wire(uint8_t *buf, const uuid_t *u)
{
	uint8_t be[16];
	int i;

	if (uuid_is16(u)) {
		le16enc(buf, u->time_low);
		return (2);
	}
	uuid_enc_be(be, u);
	for (i = 0; i < 16; i++)
		buf[i] = be[15 - i];
	return (16);
}

static void
uuid_from_wire(uuid_t *u, const uint8_t *buf, size_t size)
{
	uint8_t be[16];
	int i;

	if (size == 2) {
		*u = uuid16(le16dec(buf));
		return;
	}
	for (i = 0; i < 16; i++)
		be[i] = buf[15 - i];
	uuid_dec_be(be, u);
}

static void
uuid_str(const uuid_t *u, char *buf, size_t len)
{
	char *s = NULL;
	uint32_t status;

	if (uuid_is16(u)) {
		snprintf(buf, len, "0x%04x", u->time_low);
		return;
	}
	uuid_to_string(u, &s, &status);
	if (status == uuid_s_ok && s != NULL) {
		snprintf(buf, len, "%s", s);
		free(s);
	} else
		snprintf(buf, len, "<invalid>");
}

/* Report the last failure, decoding a pending ATT error if there is one. */
static void
report_error(struct att_session *ss, const char *what)
{
	uint8_t err;
	uint16_t handle;

	if (errno == EPROTO && att_geterror(ss, &err, &handle) == 0)
		warnx("%s: ATT error 0x%02x (%s) at handle 0x%04x",
		    what, err, att_strerror(err), handle);
	else
		warn("%s", what);
}

/* True if the last att_* call failed with the given ATT error code. */
static bool
last_att_error_is(struct att_session *ss, uint8_t code)
{
	uint8_t err;
	uint16_t handle;

	return (errno == EPROTO && att_geterror(ss, &err, &handle) == 0 &&
	    err == code);
}

static void
print_hex(const uint8_t *buf, size_t len)
{
	size_t i, n = MIN(len, HEXDUMP_LEN);

	for (i = 0; i < n; i++)
		printf("%02x", buf[i]);
	if (len > n)
		printf("... (%zu bytes total)", len);
}

/*
 * Method 1: discover primary services with a Read By Group Type Request.
 * Returns the number of services, or -1 on error.
 */
static ssize_t
find_services_group_type(struct att_session *ss, struct service *svc,
    size_t nsvc)
{
	uint8_t buf[ATT_PDU_MAX];
	uuid_t type = uuid16(GATT_SERVICE_PRIMARY);
	ssize_t r;
	size_t i, n, esize;

	r = att_read_by_group_type(ss, 0x0001, 0xffff, &type, buf,
	    sizeof(buf));
	if (r < 0)
		return (-1);
	esize = buf[0];	/* item length: handle, end handle, uuid */
	n = (size_t)(r - 1) / esize;
	if (n > nsvc)
		n = nsvc;
	for (i = 0; i < n; i++) {
		const uint8_t *p = buf + 1 + i * esize;

		svc[i].handle = le16dec(p);
		svc[i].end = le16dec(p + 2);
		uuid_from_wire(&svc[i].uuid, p + 4, esize - 4);
	}
	return ((ssize_t)n);
}

/*
 * Method 2: discover services with Find Information Requests over the
 * whole attribute range.  Primary and secondary services are reported;
 * group end handles are derived from the surrounding handles.
 */
static ssize_t
find_services_find_info(struct att_session *ss, struct service *svc,
    size_t nsvc)
{
	struct att_info info[8];
	uint16_t start = 0x0001, maxhandle = 0;
	size_t i, n = 0;
	ssize_t r;

	for (;;) {
		r = att_find_info(ss, start, 0xffff, info, nitems(info));
		if (r < 0) {
			if (last_att_error_is(ss, ATT_ERR_ATTRIBUTE_NOT_FOUND))
				break;	/* end of the attribute database */
			return (-1);
		}
		if (r == 0 || info[r - 1].handle == 0xffff)
			break;
		for (i = 0; i < (size_t)r; i++) {
			if (info[i].handle > maxhandle)
				maxhandle = info[i].handle;
			if (!uuid_is16(&info[i].uuid) ||
			    (info[i].uuid.time_low != GATT_SERVICE_PRIMARY &&
			    info[i].uuid.time_low != GATT_SERVICE_SECONDARY))
				continue;
			if (n < nsvc) {
				svc[n].handle = info[i].handle;
				svc[n].end = 0;
				svc[n].uuid = info[i].uuid;
				n++;
			}
		}
		start = info[r - 1].handle + 1;
	}
	/* Derive group end handles from the next service handle. */
	for (i = 0; i < n; i++)
		svc[i].end = (i + 1 < n) ? svc[i + 1].handle - 1 : maxhandle;
	return ((ssize_t)n);
}

static bool
service_equal(const struct service *a, const struct service *b)
{
	uint32_t status;

	return (a->handle == b->handle && a->end == b->end &&
	    uuid_compare(&a->uuid, &b->uuid, &status) == 0 &&
	    status == uuid_s_ok);
}

static void
print_services(const struct service *svc, size_t n, const char *what)
{
	size_t i;

	printf("%s: %zu service(s)\n", what, n);
	for (i = 0; i < n; i++) {
		char ubuf[40];
		const char *kind = "";

		uuid_str(&svc[i].uuid, ubuf, sizeof(ubuf));
		if (uuid_is16(&svc[i].uuid))
			kind = svc[i].uuid.time_low == GATT_SERVICE_PRIMARY ?
			    " primary" : " secondary";
		printf("  0x%04x-0x%04x %s%s\n", svc[i].handle, svc[i].end,
		    ubuf, kind);
	}
}

/*
 * Compare two service lists.  Services only present in b that are
 * secondary are ignored, since a holds primary services only.
 */
static void
compare_services(const struct service *a, size_t na, const char *aname,
    const struct service *b, size_t nb, const char *bname)
{
	size_t i, j;
	int mismatches = 0;

	for (i = 0; i < na; i++) {
		for (j = 0; j < nb; j++)
			if (service_equal(&a[i], &b[j]))
				break;
		if (j == nb) {
			char ubuf[40];

			uuid_str(&a[i].uuid, ubuf, sizeof(ubuf));
			warnx("%s service 0x%04x (%s) not confirmed by %s",
			    aname, a[i].handle, ubuf, bname);
			mismatches++;
		}
	}
	for (i = 0; i < nb; i++) {
		if (!uuid_is16(&b[i].uuid) ||
		    b[i].uuid.time_low != GATT_SERVICE_PRIMARY)
			continue;
		for (j = 0; j < na; j++)
			if (service_equal(&a[i], &b[j]))
				break;
		if (j == na) {
			char ubuf[40];

			uuid_str(&b[i].uuid, ubuf, sizeof(ubuf));
			warnx("%s service 0x%04x (%s) not confirmed by %s",
			    bname, b[i].handle, ubuf, aname);
			mismatches++;
		}
	}
	if (mismatches == 0)
		printf("services: %s and %s agree\n", aname, bname);
	else
		failures += mismatches;
}

/*
 * Method 3: cross-check one service with a Find By Type Value Request.
 * The primary service declaration has type GATT_SERVICE_PRIMARY and its
 * value is the service UUID.  Returns 0 if exactly the expected range
 * was found.
 */
static int
check_service_find_by_type_value(struct att_session *ss,
    const struct service *s)
{
	struct att_range ranges[4];
	uuid_t type = uuid16(GATT_SERVICE_PRIMARY);
	uint8_t val[16];
	size_t nval = uuid_to_wire(val, &s->uuid);
	ssize_t i, r;
	int found = 0;

	r = att_find_by_type_value(ss, 0x0001, 0xffff, &type, val, nval,
	    ranges, nitems(ranges));
	if (r < 0) {
		report_error(ss, "att_find_by_type_value");
		failures++;
		return (-1);
	}
	for (i = 0; i < r; i++)
		if (ranges[i].start == s->handle && ranges[i].end == s->end)
			found++;
	if (found != 1) {
		warnx("service 0x%04x: find_by_type_value returned %d"
		    " matching range(s), expected 1", s->handle, found);
		failures++;
		return (-1);
	}
	return (0);
}

/*
 * Read the characteristic declarations of one service with a Read By
 * Type Request (type GATT_CHARACTERISTIC).
 */
static ssize_t
find_characteristics(struct att_session *ss, uint16_t start, uint16_t end,
    struct characteristic *chr, size_t nchr)
{
	uint8_t buf[ATT_PDU_MAX];
	uuid_t type = uuid16(GATT_CHARACTERISTIC);
	ssize_t r;
	size_t i, n, esize;

	r = att_read_by_type(ss, start, end, &type, buf, sizeof(buf));
	if (r < 0)
		return (-1);
	esize = buf[0];	/* handle, properties, value handle, uuid */
	n = (size_t)(r - 1) / esize;
	if (n > nchr)
		n = nchr;
	for (i = 0; i < n; i++) {
		const uint8_t *p = buf + 1 + i * esize;

		chr[i].decl = le16dec(p);
		chr[i].props = p[2];
		chr[i].value = le16dec(p + 3);
		uuid_from_wire(&chr[i].uuid, p + 5, esize - 5);
	}
	return ((ssize_t)n);
}

/*
 * Read a value with att_read, continuing with att_read_blob while the
 * value fills a whole PDU.
 */
static ssize_t
read_value(struct att_session *ss, uint16_t handle, uint8_t *buf,
    size_t buflen)
{
	ssize_t r;
	size_t len;
	int mtu = att_getmtu(ss);

	r = att_read(ss, handle, buf, buflen);
	if (r < 0)
		return (-1);
	len = r;
	while (len == (size_t)mtu - 1 && len < buflen) {
		ssize_t b = att_read_blob(ss, handle, len, buf + len,
		    MIN((size_t)mtu - 1, buflen - len));

		if (b < 0) {
			/* A value that is an exact multiple of the MTU
			 * ends with Invalid Offset. */
			if (last_att_error_is(ss, ATT_ERR_INVALID_OFFSET))
				break;
			return (-1);
		}
		if (b == 0)
			break;
		len += b;
	}
	return ((ssize_t)len);
}

/*
 * Enumerate the characteristics of every discovered primary service and
 * read each readable value individually.  Values are remembered for the
 * multi-read cross-checks.
 */
static void
read_service_values(struct att_session *ss, const struct service *svc,
    size_t nsvc)
{
	struct characteristic chr[MAX_CHARACTERISTICS];
	size_t i, j;

	for (i = 0; i < nsvc; i++) {
		ssize_t nchr = find_characteristics(ss, svc[i].handle,
		    svc[i].end, chr, nitems(chr));

		if (nchr < 0) {
			if (last_att_error_is(ss,
			    ATT_ERR_ATTRIBUTE_NOT_FOUND))
				continue;
			report_error(ss, "att_read_by_type");
			failures++;
			continue;
		}
		for (j = 0; j < (size_t)nchr; j++) {
			char ubuf[40];
			ssize_t r;

			uuid_str(&chr[j].uuid, ubuf, sizeof(ubuf));
			printf("  characteristic 0x%04x props 0x%02x"
			    " value 0x%04x %s\n", chr[j].decl, chr[j].props,
			    chr[j].value, ubuf);
			if (chr[j].value == 0 || !(chr[j].props & 0x02))
				continue;	/* no value or not readable */
			if (nvalues >= MAX_VALUES)
				break;
			r = read_value(ss, chr[j].value, values[nvalues].buf,
			    VALUE_LEN_MAX);
			if (r < 0) {
				report_error(ss, "att_read");
				continue;
			}
			values[nvalues].handle = chr[j].value;
			values[nvalues].len = r;
			printf("    value: ");
			print_hex(values[nvalues].buf, r);
			printf("\n");
			nvalues++;
		}
	}
}

/*
 * Cross-check the individually read values with a Read Multiple Variable
 * Request, which prefixes each value with its length.
 */
static void
check_read_multi_var(struct att_session *ss)
{
	uint8_t buf[ATT_PDU_MAX];
	uint16_t handles[MAX_VALUES];
	size_t i, n = nvalues, maxn, off = 0;
	ssize_t r;

	maxn = (att_getmtu(ss) - 1) / 2;
	if (n > maxn)
		n = maxn;
	if (n < 2) {
		printf("read_multi_var: need at least 2 values, have %zu,"
		    " skipped\n", n);
		return;
	}
	for (i = 0; i < n; i++)
		handles[i] = values[i].handle;

	r = att_read_multi_var(ss, handles, n, buf, sizeof(buf));
	if (r < 0) {
		report_error(ss, "att_read_multi_var");
		failures++;
		return;
	}
	for (i = 0; i < n; i++) {
		size_t vlen;

		if (off >= (size_t)r) {
			warnx("read_multi_var: response truncated");
			failures++;
			return;
		}
		vlen = buf[off++];
		if (off + vlen > (size_t)r) {
			warnx("read_multi_var: malformed response");
			failures++;
			return;
		}
		if (vlen != values[i].len ||
		    memcmp(buf + off, values[i].buf, vlen) != 0) {
			warnx("read_multi_var: handle 0x%04x differs from"
			    " att_read", handles[i]);
			failures++;
		}
		off += vlen;
	}
	printf("read_multi_var: %zu value(s) compared\n", n);
}

/*
 * Cross-check with a Read Multiple Request, which concatenates
 * equal-length values.  Picks the first pair of values with identical
 * lengths.
 */
static void
check_read_multi(struct att_session *ss)
{
	uint8_t buf[ATT_PDU_MAX];
	uint16_t handles[2];
	size_t i, j, len;
	ssize_t r;

	for (i = 0; i < nvalues; i++) {
		for (j = i + 1; j < nvalues; j++)
			if (values[i].len == values[j].len &&
			    values[i].len > 0 &&
			    2 * values[i].len <= sizeof(buf))
				break;
		if (j < nvalues)
			break;
	}
	if (i == nvalues) {
		printf("read_multi: no pair of equal-length values,"
		    " skipped\n");
		return;
	}
	len = values[i].len;
	handles[0] = values[i].handle;
	handles[1] = values[j].handle;

	r = att_read_multi(ss, handles, 2, buf, sizeof(buf));
	if (r < 0) {
		report_error(ss, "att_read_multi");
		failures++;
		return;
	}
	if (r != (ssize_t)(2 * len) ||
	    memcmp(buf, values[i].buf, len) != 0 ||
	    memcmp(buf + len, values[j].buf, len) != 0) {
		warnx("read_multi: data differs from att_read");
		failures++;
		return;
	}
	printf("read_multi: handles 0x%04x + 0x%04x match individual"
	    " reads\n", handles[0], handles[1]);
}

static int
hexval(int c)
{
	if (c >= '0' && c <= '9')
		return (c - '0');
	if (c >= 'a' && c <= 'f')
		return (c - 'a' + 10);
	if (c >= 'A' && c <= 'F')
		return (c - 'A' + 10);
	return (-1);
}

/* Parse a "handle:hexdata" argument for the write test options. */
static size_t
parse_write_arg(char *arg, uint16_t *handle, uint8_t *data, size_t datasize)
{
	char *colon = strchr(arg, ':');
	char *end;
	unsigned long h;
	size_t n = 0;

	if (colon == NULL)
		errx(1, "write argument must be handle:hexdata");
	*colon++ = '\0';
	h = strtoul(arg, &end, 0);
	if (*end != '\0' || h == 0 || h > 0xffff)
		errx(1, "invalid handle: %s", arg);
	*handle = h;
	while (*colon != '\0') {
		int hi, lo;

		if (colon[1] == '\0')
			errx(1, "odd number of hex digits in %s", colon);
		hi = hexval(colon[0]);
		lo = hexval(colon[1]);
		if (hi < 0 || lo < 0)
			errx(1, "invalid hex data: %s", colon);
		if (n >= datasize)
			errx(1, "hex data too long");
		data[n++] = (hi << 4) | lo;
		colon += 2;
	}
	if (n == 0)
		errx(1, "empty hex data");
	return (n);
}

static void
usage(void)
{
	fprintf(stderr, "usage: readtest [-r] [-n node] [-m mtu]"
	    " [-w handle:hexdata] [-p handle:hexdata] bdaddr\n");
	exit(1);
}

int
main(int argc, char *argv[])
{
	struct att_session *ss;
	struct service svc1[MAX_SERVICES], svc2[MAX_SERVICES];
	bdaddr_t local, remote;
	uint8_t addrtype = BDADDR_LE_PUBLIC;
	uint8_t wr_data[VALUE_LEN_MAX], pw_data[VALUE_LEN_MAX];
	uint16_t wr_handle = 0, pw_handle = 0;
	const char *node = "ubt0hci";
	size_t wr_len = 0, pw_len = 0, i;
	ssize_t n1, n2;
	int ch, mtu = 247, mtr;

	while ((ch = getopt(argc, argv, "n:m:rw:p:")) != -1) {
		switch (ch) {
		case 'r':
			addrtype = BDADDR_LE_RANDOM;
			break;
		case 'n':
			node = optarg;
			break;
		case 'm':
			mtu = strtol(optarg, NULL, 0);
			break;
		case 'w':
			wr_len = parse_write_arg(optarg, &wr_handle,
			    wr_data, sizeof(wr_data));
			break;
		case 'p':
			pw_len = parse_write_arg(optarg, &pw_handle,
			    pw_data, sizeof(pw_data));
			break;
		default:
			usage();
		}
	}
	argc -= optind;
	argv += optind;
	if (argc != 1)
		usage();
	if (mtu < ATT_MTU_MIN_LE || mtu > ATT_PDU_MAX)
		errx(1, "MTU must be between %d and %d", ATT_MTU_MIN_LE,
		    ATT_PDU_MAX);

	if (bt_devaddr(node, &local) < 1)
		err(1, "failed to get address of local node %s", node);
	if (!bt_aton(argv[0], &remote))
		errx(1, "invalid peripheral address: %s", argv[0]);

	ss = att_open(&local, &remote, addrtype);
	if (ss == NULL)
		err(1, "att_open");

	mtr = att_exchange_mtu(ss, mtu);
	if (mtr < 0)
		report_error(ss, "att_exchange_mtu");
	else
		printf("MTU: peer %d, negotiated %d\n", mtr, att_getmtu(ss));

	/* Method 1: Read By Group Type. */
	n1 = find_services_group_type(ss, svc1, nitems(svc1));
	if (n1 < 0) {
		report_error(ss, "att_read_by_group_type");
		att_close(ss);
		return (1);
	}
	print_services(svc1, n1, "read_by_group_type");

	/* Method 2: Find Information over the whole attribute range. */
	n2 = find_services_find_info(ss, svc2, nitems(svc2));
	if (n2 < 0)
		report_error(ss, "att_find_info");
	else {
		print_services(svc2, n2, "find_info");
		compare_services(svc1, n1, "read_by_group_type",
		    svc2, n2, "find_info");
	}

	/* Method 3: Find By Type Value per service. */
	for (i = 0; i < (size_t)n1; i++)
		check_service_find_by_type_value(ss, &svc1[i]);

	/* Characteristics and individually read values per service. */
	read_service_values(ss, svc1, n1);

	check_read_multi_var(ss);
	check_read_multi(ss);

	/* Optional write coverage. */
	if (wr_len > 0) {
		if (att_write(ss, wr_handle, wr_data, wr_len) < 0)
			report_error(ss, "att_write");
		else
			printf("att_write: handle 0x%04x ok\n", wr_handle);
		if (att_write_cmd(ss, wr_handle, wr_data, wr_len) < 0)
			report_error(ss, "att_write_cmd");
		else
			printf("att_write_cmd: handle 0x%04x ok\n",
			    wr_handle);
	}
	if (pw_len > 0) {
		if (att_prepare_write(ss, pw_handle, 0, pw_data, pw_len) < 0)
			report_error(ss, "att_prepare_write");
		else if (att_execute_write(ss, false) < 0)
			report_error(ss, "att_execute_write(cancel)");
		else
			printf("prepare_write + execute_write(cancel):"
			    " handle 0x%04x ok\n", pw_handle);
	}

	att_close(ss);
	if (failures != 0) {
		warnx("%d comparison(s) failed", failures);
		return (1);
	}
	return (0);
}
