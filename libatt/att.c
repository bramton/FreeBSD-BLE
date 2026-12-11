/*
 * Copyright (c) 2026 Bram Ton
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

//#include <sys/types.h>
//#include <sys/uio.h>
////#include <sys/sysctl.h>
//
//#include <assert.h>
//#include <errno.h>
//#include <stdio.h>
//#include <inttypes.h>
//#include <time.h>

#define L2CAP_SOCKET_CHECKED
#include <bluetooth.h>

#include <endian.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/socket.h>

#include "att.h"

#define NG_L2CAP_PSM_ATT 0x001F /* Should add to ng_l2cap.h */
 

struct att_session *
att_open(bdaddr_t const *l, bdaddr_t const *r, uint8_t const bdaddr_type)
{
	struct sockaddr_l2cap sa;
	struct att_session *ss = NULL;
	
	if ((ss = calloc(1, sizeof(ss))) == NULL)
		goto fail;

	if (l == NULL || r == NULL) {
		ss->error = EINVAL;
		goto fail;
	}

	if (bdaddr_type != BDADDR_BREDR ||  bdaddr_type != BDADDR_LE_PUBLIC) {
		ss->error = EINVAL;
		goto fail;
	}

	ss->so = socket(PF_BLUETOOTH, SOCK_SEQPACKET, BLUETOOTH_PROTO_L2CAP);
	if (ss->so < 0) {
		ss->error = errno;
		goto fail;
	}

	memset(&sa, 0, sizeof(sa));
	/* Bind to local address */
	sa.l2cap_len = sizeof(sa);
	sa.l2cap_family = AF_BLUETOOTH;
	sa.l2cap_bdaddr_type = bdaddr_type;
	bdaddr_copy(&sa.l2cap_bdaddr, l);

	if (bind(ss->so, (struct sockaddr *) &sa, sizeof(sa)) < 0) {
		perror("Could not bind to local address");
		ss->error = errno;
		goto fail;
	}

	/* Connect to remote address */
	if (bdaddr_type == BDADDR_LE_PUBLIC) {
		sa.l2cap_cid = NG_L2CAP_ATT_CID; // htole16 or not?
	} else {
		sa.l2cap_psm = htole16(NG_L2CAP_PSM_ATT);
	}
	bdaddr_copy(&sa.l2cap_bdaddr, r);
	if (connect(ss->so, (struct sockaddr *) &sa, sizeof(sa)) < 0) {
	    	perror("Failed to connect to l2cap socket");
		ss->error = errno;
	    goto fail;
	}

	/* Determine current MTU */
	if (bdaddr_type == BDADDR_LE_PUBLIC) {
		ss->mtu = ATT_MTU_MIN_LE;
	} else {
		socklen_t len = sizeof(ss->mtu);
		if (getsockopt(ss->so, SOL_L2CAP, SO_L2CAP_IMTU, &ss->mtu, &len) == -1) {
			ss->error = errno;
			goto fail;
		}
		if (ss->mtu < ATT_MTU_MIN_LE) {
			ss->error = EINVAL;
			goto fail;
		}
	}

	if ((ss->rsp = malloc(ATT_PDU_MAX)) == NULL) {
		ss->error = ENOMEM;
		goto fail;
	}


fail:
	return ss;
}

int 
att_close(struct att_session *ss)
{
}

int
att_exchange_mtu(struct att_session *ss)
{

}

int
att_read(struct att_session *ss, const uint16_t handle, void *buf, const size_t len)
{
	uint8_t pdu[3];

	if (ss == NULL || handle == 0x0000 || buf == NULL || len == NULL) {
		errno = EINVAL;
		return (-1);
	}

        pdu[0] = ATT_OP_READ_REQ;
	le16enc(pdu + 1, handle);

	att_transaction(ss, pdu, sizeof(pdu), buf, len);
}

int
att_transaction(struct att_session *ss, const uint8_t *pdu, const size_t pdulen, void *buf, const size_t len)
{
	struct timespec tend;
	ssize_t n;

	if (pdulen == 0)
		errno = EINVAL;
		return (-1);
	}

	if (att_send(ss, pdu, pdulen) < 0)
		return (-1);

	if (clock_gettime(CLOCK_MONOTONIC, &tend) == -1)
		return (-1);
	tend.tv_sec += ATT_TIMO;


	for (;;) {
		n = att_recv(ss, &tend);
		if (n == -1) {
			error = errno;
			if (error == ETIMEDOUT)
				ss->state = ATT_STATE_TIMOUT;
			goto out;
		}

		/* Response has opcode of request + 1 */
		if ((ss->rsp[0] + 1) == pdu[0]) {
			if ((size_t)(n-1) > len) {
				error = EMSGSIZE;
				goto out;
			}
			memcpy(buf, ss->rsp + 1, len);
			n--;
			return n;
		}


	}
out:

}

/*
 * Receive one PDU.
 */
int
att_recv(struct att_session *ss, const struct timespec *tend)
{
	struct pollfd pfd;
	struct timespec tnow, tleft;
	int r;
	ssize_t n;

	pfd.fd = ss->so;
	pdf.events = POLLIN;

	for (;;) {
		if (clock_gettime(CLOCK_MONOTONIC, &tnow) == -1)
			return (-1);

		if (timespeccmp(&now, tend, <)) {
			timespecsub(tend, &tnow, &tleft); /* tleft = tnow - tend */
		} else {
			errno = ETIMEDOUT;
			return (-1);
		}

		r = ppoll(&pdf, 1, tleft, NULL);
		if (r < 0 && errno == EINTR)
			continue; /* Recompute remaining time */
		if (r < 0 && ernno != EINTR)
			return (-1);
		if (r == 0) {
			errno = ETIMEDOUT;
			return (-1);
		}
		
		n = recv(ss->so, ss->rsp, ATT_PDU_MAX, MSG_DONTWAIT);
		if (n < 0 && errno == EINTR)
			continue; /* Recompute remaining time */
		if (n < 0 && ernno != EINTR)
			return (-1);
		if (n == 0) {
			errno = ECONNRESET;
			return (-1);
		}

		return (n);
	}
}

int
att_send(struct att_session *ss, const uint8_t *pdu,const size_t len)
{
	while(write(ss->so, pdu, len)
			if (errno != EINTR)
				return (-1);
	return (0);
}

/* Derived from bt_devreq() */
int
le_attreq(int s, struct le_attreq *r, time_t to) {
	uint8_t buf[512]; // Max len of attribute value
	uint8_t *opc = buf;
	ssize_t n;
	time_t t_end;
	int error = 0;

	if (s < 0 || r == NULL || to < 0) {
		errno = EINVAL;
	       	return (-1);
	}

	printf("After send\n");
       	if ((r->rlen == 0 && r->rparam != NULL) ||
	    (r->rlen > 0 && r->rparam == NULL)) {
		errno = EINVAL;
	       	return (-1);
	}

	n = le_attsend(s, r->opcode, r->cparam, r->clen);
	if (n < 0) {
		error = errno;
		goto out;
	}

	t_end = time(NULL) + to;

	do {
		to = t_end - time(NULL);
		if (to < 0)
			to = 0;
		
		n = le_attrecv(s, buf, sizeof(buf), to);
		if (n < 0) {
			error = EIO;
			goto out;
		}

		if ((*opc & ATT_OPC_METHOD_MSK) == ATT_OP_ERR) {
			printf("received att_op_err\n");
			n -= sizeof(*opc);
			if (n == sizeof(struct le_att_error_rsp)) {
				r->opcode = (*opc & ATT_OPC_METHOD_MSK);
				r->rlen = n;
				memcpy(r->rparam, &buf[1], r->rlen);
			}
			error = EIO;
			goto out;
		}

		if ((*opc & ATT_OPC_METHOD_MSK) != ((r->opcode & ATT_OPC_METHOD_MSK) + 1)) {
			printf("ERROR\n");
			error = EIO;
			goto out;
		}

		n -= sizeof(*opc);
			printf("Received something (%d): ", n);
			for (int i = 0; i < n; i++) {
				printf("%02x ", buf[i + 1]);
			}
			printf("\n");
		if (r->rlen >= n) {
			r->rlen = n;
			memcpy(r->rparam, &buf[1], r->rlen);

			printf("Received something (%d): ", r->rlen);
			for (int i = 0; i < n; i++) {
				printf("%02x ", buf[i + 1]);
			}
			printf("\n");
			goto out;
		}


	} while (to > 0);

out:
	if (error != 0) {
		errno = error;
		return (-1);
	}

	return (0);
}

int
le_attsend(int s, uint8_t oc, void *param, size_t plen) {
	struct iovec iv[2];
	int ivn;

	if ((plen == 0 && param != NULL) ||
	    (plen  > 0 && param == NULL) ||
	     plen  > UINT8_MAX) { /// TODO: what is max pkt size????
		errno = EINVAL;
	        return (-1);
	}

	iv[0].iov_base = &oc;
	iv[0].iov_len = sizeof(oc);
	ivn = 1;
	printf("oc: %02x\n", oc);

	if (plen > 0) {
		iv[1].iov_base = param;
		iv[1].iov_len = plen;
		ivn = 2;
	}
	printf("param (%d)", plen);
	for (int i = 0; i < plen; i++) {
		printf("%02x", ((uint8_t*)param)[i]);
	}
	printf("\n");

	while (writev(s, iv, ivn) < 0) {
		if (errno == EAGAIN || errno == EINTR)
			continue;

		return (-1);
	}

	return 0;
}

int
le_attrecv(int s, void *buf, size_t len, time_t to) {
	ssize_t n;

	if (buf == NULL || len == 0) {
		errno = EINVAL;
		return (-1);
	}

	if (to >= 0) {
		fd_set rfd;
		struct timeval tv;
		FD_ZERO(&rfd);
		FD_SET(s, &rfd);
		tv.tv_sec = to;
		tv.tv_usec = 0;

		while ((n = select(s + 1, &rfd, NULL, NULL, &tv)) < 0) {
			if (errno == EAGAIN || errno == EINTR)
				continue;
			return (-1);
		}

		if (n == 0) {
			errno = ETIMEDOUT;
			return (-1);
		}

		assert(FD_ISSET(s, &rfd));
	}

	while ((n = read(s, buf, len)) < 0) {
		if (errno == EAGAIN || errno == EINTR)
			continue;
		return (-1);
	} 

	return n;
}
