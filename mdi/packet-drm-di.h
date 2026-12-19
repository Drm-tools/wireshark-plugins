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

#include <epan/packet.h>
#include "drm-data.h"

extern int proto_drm_di;
extern int proto_drm_fac;

void MjdToDate(guint32 Mjd, guint32 *Year, guint32 *Month, guint32 *Day);

/* Per-packet DRM multiplex state, shared between the DI sub-dissectors.
 * Stored on the conversation by dissect_di() and attached to each packet. */
drm_data_t *get_drm_data(packet_info *pinfo);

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