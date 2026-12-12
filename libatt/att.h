/*
 * Copyright (c) 2015 Takanori Watanabe
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */
#ifndef _ATT_H_
#define _ATT_H_

#include <bluetooth.h>
#include <time.h>
#include <sys/types.h>

#define ATT_OP_ERR 1
#define ATT_OP_MTU_REQ 2
#define ATT_OP_MTU_RES 3
#define ATT_OP_FIND_INFO_REQ 4
#define ATT_OP_FIND_INFO_RES 5
#define ATT_OP_FIND_TYPE_REQ 6
#define ATT_OP_FIND_TYPE_RES 7
#define ATT_OP_READ_TYPE_REQ 8
#define ATT_OP_READ_TYPE_RES 9
#define ATT_OP_READ_REQ 0xa
#define ATT_OP_READ_RES 0xb
#define ATT_OP_READ_BLOB_REQ 0xc
#define ATT_OP_READ_BLOB_RES 0xd
#define ATT_OP_READ_MULT_REQ 0xe
#define ATT_OP_READ_MULT_RES 0xf
#define ATT_OP_READ_BY_GROUP_REQ 0x10
#define ATT_OP_READ_BY_GROUP_RES 0x11
#define ATT_OP_WRITE_REQ 0x12
#define ATT_OP_WRITE_RES 0x13
#define ATT_OP_PREP_WRITE_REQ 0x16
#define ATT_OP_PREP_WRITE_RES 0x17
#define ATT_OP_EXE_WRITE_REQ 0x18
#define ATT_OP_EXE_WRITE_RSP 0x19

#define ATT_OP_HANDLE_NTF 0x1b
#define ATT_OP_HANDLE_IND 0x1d
#define ATT_OP_HANDLE_CFM 0x1e

#define ATT_OP_MULTI_VAR_REQ 0x20
#define ATT_OP_MULTI_VAR_RSP 0x21

#define ATT_OP_MULTI_HANDLE_NTF 0x23
#define ATT_OP_WRITE_CMD 0x52
#define ATT_OP_WRITE_SGN_CMD 0xd2

#define ATT_OPC_METHOD_MSK 0x3f

#define ATT_MTU_MIN_LE 23 /* Actually specified by GATT */
#define ATT_PDU_MAX (512 + 5)
#define ATT_TIMO     30 /* Time out for transactions (s) */

#define ATT_STATE_TIMO 0x01

struct att_session {
	int so; /* Socket L2CAP */
	int error;
	uint8_t state;
	uint16_t mtu;
	uint8_t *rsp;
};

struct att_session * att_open(bdaddr_t const *l, bdaddr_t const *r, uint8_t const bdaddr_type);
void att_close(struct att_session *ss);
static ssize_t att_transaction(struct att_session *ss, const uint8_t *pdu, const size_t pdulen, void *buf, const size_t len);
static int att_send(struct att_session *ss, const uint8_t *pdu, const size_t len);
static int att_recv(struct att_session *ss, const struct timespec *tend);

ssize_t att_read(struct att_session *ss, const uint16_t handle, void *buf, const size_t len);

#endif /* _ATT_H_ */
