/* packet-drm-di.h
 * Routines for Digital Radio Mondiale Multiplex Distribution Interface Protocol
 * Copyright 2006, British Broadcasting Corporation
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#ifndef __PACKET_DRM_DI_H
#define __PACKET_DRM_DI_H

#include "drm-compat.h"
#include "drm-data.h"

extern int proto_drm_di;
extern int proto_drm_fac;

void MjdToDate(uint32_t Mjd, uint32_t *Year, uint32_t *Month, uint32_t *Day);

/* The multiplex state to use while dissecting this frame.
 *
 * On the first pass this is the conversation's running state, which the
 * FAC/SDC dissectors update. On later passes it is a scratch copy of the
 * state as it was when the frame was first dissected, so a frame always
 * decodes the same way, whatever was dissected before it.
 * NULL outside a DI tag packet. */
drm_data_t *get_drm_data(packet_info *pinfo);

/* The multiplex state that describes this frame's MSC streams (str0-str3).
 * For MDI, and for RSCI with short interleaving, this is get_drm_data().
 * For RSCI with long interleaving (or robustness mode E) the MSC data comes
 * out of the de-interleaver 4 (5) frames after its FAC and SDC (TS 102 349
 * clause 5.3), so this is the state as it was at the end of that earlier
 * frame. It is read only. NULL outside a DI tag packet. */
drm_data_t *get_drm_msc_data(packet_info *pinfo);

/* The conversation state, for code that keeps first-pass bookkeeping such
 * as packet mode reassembly. NULL on later passes and outside DI. */
drm_conv_t *get_drm_conv(packet_info *pinfo);

void proto_register_drm_fac(int proto);
void proto_register_drm_sdc(int proto);
void proto_register_drm_msc(int proto);
void proto_register_drm_rsci(int proto);
void register_sdc_dissectors(int proto);
void register_msc_dissectors(int proto);
void register_rsci_dissectors(int proto);
void proto_register_drm_packet_mode(void);
void proto_reg_handoff_drm_packet_mode(void);

int dissect_fac(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data);

#endif
