/* packet-drm-msc.c
 * Routines for Digital Radio Mondiale Multiplex Distribution Interface Protocol
 * Main Service Channel (MSC) streams
 * Copyright 2007, British Broadcasting Corporation
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include <epan/packet.h>
#include <string.h>
#include "packet-drm-di.h"
#include "drm-data.h"

int proto_drm_msc = -1;

static heur_dissector_list_t msc_heur_list;
static heur_dissector_list_t msc_audio_heur_list;
static heur_dissector_list_t msc_text_heur_list;
static heur_dissector_list_t msc_data_heur_list;

static int hf_audio[4] = {-1,-1,-1,-1};
static int hf_text[4] = {-1,-1,-1,-1};
static int hf_data[4] = {-1,-1,-1,-1};

static gint ett_msc = -1;

void
proto_register_drm_msc(int proto _U_)
{
  static hf_register_info hf[] = {
    {&hf_audio[0],
     {"audio in stream 0", "drm-msc.str0.audio",
      FT_BYTES, BASE_NONE, NULL, 0,
      "audio in stream 0", HFILL}
     },
    {&hf_audio[1],
     {"audio in stream 1", "drm-msc.str1.audio",
      FT_BYTES, BASE_NONE, NULL, 0,
      "audio in stream 1", HFILL}
     },
    {&hf_audio[2],
     {"audio in stream 2", "drm-msc.str2.audio",
      FT_BYTES, BASE_NONE, NULL, 0,
      "audio in stream 2", HFILL}
     },
    {&hf_audio[3],
     {"audio in stream 3", "drm-msc.str3.audio",
      FT_BYTES, BASE_NONE, NULL, 0,
      "audio in stream 3", HFILL}
     },
    {&hf_text[0],
     {"text in stream 0", "drm-msc.str0.text",
      FT_BYTES, BASE_NONE, NULL, 0,
      "text in stream 0", HFILL}
     },
    {&hf_text[1],
     {"text in stream 1", "drm-msc.str1.text",
      FT_BYTES, BASE_NONE, NULL, 0,
      "text in stream 1", HFILL}
     },
    {&hf_text[2],
     {"text in stream 2", "drm-msc.str2.text",
      FT_BYTES, BASE_NONE, NULL, 0,
      "text in stream 2", HFILL}
     },
    {&hf_text[3],
     {"text in stream 3", "drm-msc.str3.text",
      FT_BYTES, BASE_NONE, NULL, 0,
      "text in stream 3", HFILL}
     },
    {&hf_data[0],
     {"data in stream 0", "drm-msc.str0.data",
      FT_BYTES, BASE_NONE, NULL, 0,
      "data in stream 0", HFILL}
     },
    {&hf_data[1],
     {"data in stream 1", "drm-msc.str1.data",
      FT_BYTES, BASE_NONE, NULL, 0,
      "data in stream 1", HFILL}
     },
    {&hf_data[2],
     {"data in stream 2", "drm-msc.str2.data",
      FT_BYTES, BASE_NONE, NULL, 0,
      "data in stream 2", HFILL}
     },
    {&hf_data[3],
     {"data in stream 3", "drm-msc.str3.data",
      FT_BYTES, BASE_NONE, NULL, 0,
      "data in stream 3", HFILL}
     }
  };

  proto_drm_msc = proto_register_protocol("DRM Main Service Channel",
      "DRM-MSC", "drm-msc");

  proto_register_field_array(proto_drm_msc, hf, array_length(hf));
  static gint *ett[] = { &ett_msc };
  proto_register_subtree_array(ett, array_length(ett));

  /* subdissector code */
  msc_heur_list = register_heur_dissector_list("drm-msc", proto_drm_msc);
  msc_audio_heur_list = register_heur_dissector_list("drm-msc.str0.audio", proto_drm_msc);
  register_heur_dissector_list("drm-msc.str1.audio", proto_drm_msc);
  register_heur_dissector_list("drm-msc.str2.audio", proto_drm_msc);
  register_heur_dissector_list("drm-msc.str3.audio", proto_drm_msc);
  msc_text_heur_list = register_heur_dissector_list("drm-msc.str0.text", proto_drm_msc);
  register_heur_dissector_list("drm-msc.str1.text", proto_drm_msc);
  register_heur_dissector_list("drm-msc.str2.text", proto_drm_msc);
  register_heur_dissector_list("drm-msc.str3.text", proto_drm_msc);
  msc_data_heur_list = register_heur_dissector_list("drm-msc.str0.data", proto_drm_msc);
  register_heur_dissector_list("drm-msc.str1.data", proto_drm_msc);
  register_heur_dissector_list("drm-msc.str2.data", proto_drm_msc);
  register_heur_dissector_list("drm-msc.str3.data", proto_drm_msc);
}

static gboolean
dissect_msc_audio(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree)
{
  drm_data_t *data = get_drm_data(pinfo);
  if (data == NULL)
    return FALSE;
  gint s = data->stream;
  if (s < 0 || s > 3 || data->stream_data[s].valid == FALSE || data->stream_data[s].audio_not_data == FALSE)
    return FALSE;
  proto_tree_add_item(tree, hf_audio[s], tvb, 0, -1, ENC_NA);
  return TRUE;
}

static gboolean
dissect_msc_text(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree)
{
  drm_data_t *data = get_drm_data(pinfo);
  if (data == NULL)
    return FALSE;
  gint s = data->stream;
  if (0 <= s && s <= 3) {
    stream_t *stream_data = &data->stream_data[s];
    if (stream_data->audio_not_data == FALSE)
      return FALSE;
    if (stream_data->text_active == FALSE)
      return FALSE;
    proto_tree_add_item(tree, hf_text[s], tvb, 0, -1, ENC_NA);
  } else {
    return FALSE;
  }
  return TRUE;
}

static gboolean
dissect_msc_data(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree)
{
  drm_data_t *data = get_drm_data(pinfo);
  if (data == NULL)
    return FALSE;
  gint s = data->stream;
  if (s < 0 || s > 3 || data->stream_data[s].valid == FALSE || data->stream_data[s].audio_not_data == TRUE)
    return FALSE;

  heur_dtbl_entry_t *hdtbl_entry = NULL;
  if (dissector_try_heuristic(msc_data_heur_list, tvb, pinfo, tree, &hdtbl_entry, NULL))
    return TRUE;

  proto_tree_add_item(tree, hf_data[s], tvb, 0, -1, ENC_NA);
  return TRUE;
}

static void
dissect_msc(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, int s)
{
  /* Always add an MSC item, so "drm-msc" can be used as a display filter
   * and streams not (yet) described by the SDC are still visible. */
  proto_item *ti = proto_tree_add_protocol_format(tree, proto_drm_msc, tvb, 0, -1,
      "DRM Main Service Channel (MSC) stream %d", s);
  proto_tree *msc_tree = proto_item_add_subtree(ti, ett_msc);
  gboolean done = FALSE;

  /* this allows external sub-dissectors for the msc */
  heur_dtbl_entry_t *hdtbl_entry = NULL;
  if (dissector_try_heuristic(msc_heur_list, tvb, pinfo, msc_tree, &hdtbl_entry, NULL))
    return;
  drm_data_t *data = get_drm_data(pinfo);
  if (data != NULL) {
    data->stream = s;
    if (data->stream_data[s].audio_not_data) {
      if (data->stream_data[s].text_active) {
        guint bytes = tvb_captured_length(tvb);
        if (bytes < 4) {
          proto_item_append_text(ti, ": audio+text but stream too small");
          done = TRUE;
        } else {
          tvbuff_t *audio_tvb = tvb_new_subset_length(tvb, 0, bytes - 4);
          tvbuff_t *text_tvb = tvb_new_subset_length(tvb, bytes - 4, 4);
          done = dissect_msc_audio(audio_tvb, pinfo, msc_tree);
          dissect_msc_text(text_tvb, pinfo, msc_tree);
        }
      } else {
        done = dissect_msc_audio(tvb, pinfo, msc_tree);
      }
    } else {
      done = dissect_msc_data(tvb, pinfo, msc_tree);
    }
  }
  if (!done) {
    proto_item_append_text(ti, " (not described by SDC)");
    proto_tree_add_item(msc_tree, hf_data[s], tvb, 0, -1, ENC_NA);
  }
}

static int
dissect_msc0(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_)
{
  dissect_msc(tvb, pinfo, tree, 0);
  return tvb_captured_length(tvb);
}

static int
dissect_msc1(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_)
{
  dissect_msc(tvb, pinfo, tree, 1);
  return tvb_captured_length(tvb);
}

static int
dissect_msc2(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_)
{
  dissect_msc(tvb, pinfo, tree, 2);
  return tvb_captured_length(tvb);
}

static int
dissect_msc3(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_)
{
  dissect_msc(tvb, pinfo, tree, 3);
  return tvb_captured_length(tvb);
}

void
register_msc_dissectors(int proto _U_)
{
  dissector_add_string("drm-di.tag", "str0", create_dissector_handle(dissect_msc0, proto_drm_msc));
  dissector_add_string("drm-di.tag", "str1", create_dissector_handle(dissect_msc1, proto_drm_msc));
  dissector_add_string("drm-di.tag", "str2", create_dissector_handle(dissect_msc2, proto_drm_msc));
  dissector_add_string("drm-di.tag", "str3", create_dissector_handle(dissect_msc3, proto_drm_msc));
}