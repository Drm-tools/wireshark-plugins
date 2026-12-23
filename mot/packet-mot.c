/* packet-mot.c
 * Routines for ETSI DAB/DRM MOT Protocol
 * Copyright 2006, British Broadcasting Corporation
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * Ref: ETSI EN 300 401 clause 5.3.3 (MSC data groups),
 *      ETSI EN 301 234 (MOT)
 *
 * Hooks as a heuristic dissector onto the "drm-packet-mode" table provided
 * by the DRM packet mode dissector (mdi/packet-drm-packet-mode.c).
 *
 * MOT objects are reassembled from their segments (header, body and
 * directory each on their own), and offered to "Follow MOT Stream" by
 * transport id: the header (data group type 3, or the object's entry in
 * the MOT directory) is one side of the stream, the body (or directory)
 * the other. Repeats of the same object in the carousel are shown once.
 * File > Export Objects > MOT saves the bodies as files, named by the
 * ContentName in their header. Both also give what there is of a body that
 * the capture does not hold completely, as long as its start is there.
 */

#define WS_BUILD_DLL
#include <wireshark.h>
#include <wsutil/plugins.h>
#include <wsutil/str_util.h>
#include <epan/packet.h>
#include <epan/expert.h>
#include <epan/reassemble.h>
#include <epan/conversation.h>
#include <epan/proto_data.h>
#include <epan/tap.h>
#include <epan/follow.h>
#include <epan/export_object.h>
#include <epan/exceptions.h>
#include <epan/to_str.h>
#include <epan/show_exception.h>
#include <stdio.h>
#include <string.h>
#include "drm-compat.h"
#include "drm-data.h"
#include "crcdrm.h"

#ifndef VERSION
#define VERSION "1.1.0"
#endif

WS_DLL_PUBLIC_DEF const char plugin_version[] = VERSION;
WS_DLL_PUBLIC_DEF const int plugin_want_major = WIRESHARK_VERSION_MAJOR;
WS_DLL_PUBLIC_DEF const int plugin_want_minor = WIRESHARK_VERSION_MINOR;

WS_DLL_PUBLIC void plugin_register(void);
WS_DLL_PUBLIC uint32_t plugin_describe(void);

void proto_register_mot(void);
void proto_reg_handoff_mot(void);
static bool dissect_mot(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data);

static int proto_mot = -1;

/* Initialize the subtree pointers */
static int ett_mot = -1;
static int ett_mot_dg = -1;
static int ett_mot_session = -1;
static int ett_mot_dir = -1;
static int ett_mot_header = -1;
static int ett_mot_param = -1;
static int ett_mot_dir_entry = -1;
static int ett_mot_segment = -1;
static int ett_mot_segments = -1;
static int ett_mot_object = -1;

static int hf_ext_flag = -1;
static int hf_crc_flag = -1;
static int hf_seg_flag = -1;
static int hf_ua_flag = -1;
static int hf_data_group_type = -1;
static int hf_ci = -1;
static int hf_ri = -1;
static int hf_ext_field = -1;
static int hf_seglast = -1;
static int hf_segnum = -1;
static int hf_dg_data = -1;
static int hf_dg_crc = -1;
static int hf_dg_crc_ok = -1;
static int hf_uafrfa = -1;
static int hf_uaftid_flag = -1;
static int hf_uafli = -1;
static int hf_uaftid = -1;
static int hf_uafadr = -1;
static int hf_dir_cf = -1;
static int hf_dir_size = -1;
static int hf_dir_no_objects = -1;
static int hf_dir_period = -1;
static int hf_dir_segsize = -1;
static int hf_dir_ext_len = -1;
static int hf_seg_rep = -1;
static int hf_seg_size = -1;
static int hf_tid = -1;
static int hf_body = -1;
static int hf_compressed_dir = -1;
static int hf_dir_entry_tid = -1;
static int hf_hdr_body_size = -1;
static int hf_hdr_header_size = -1;
static int hf_hdr_content_type = -1;
static int hf_hdr_content_subtype = -1;
static int hf_param_pli = -1;
static int hf_param_id = -1;
static int hf_param_time = -1;
static int hf_param_value = -1;
static int hf_param_text = -1;
static int hf_segs_received = -1;
static int hf_segs_total = -1;
static int hf_param_len = -1;
static int hf_param_data = -1;
static int hf_content_name_charset = -1;
static int hf_content_name = -1;
static int hf_from_directory = -1;
static int hf_repeat_of = -1;
static int hf_object = -1;
static int hf_object_tid = -1;
static int hf_object_name = -1;
static int hf_object_size = -1;
static int hf_header_in = -1;

static int hf_mot_segments = -1;
static int hf_mot_segment = -1;
static int hf_mot_segment_overlap = -1;
static int hf_mot_segment_overlap_conflicts = -1;
static int hf_mot_segment_multiple_tails = -1;
static int hf_mot_segment_too_long_segment = -1;
static int hf_mot_segment_error = -1;
static int hf_mot_segment_count = -1;
static int hf_mot_reassembled_in = -1;
static int hf_mot_reassembled_length = -1;
static int hf_mot_reassembled_data = -1;

static expert_field ei_mot_bad_length = EI_INIT;
static expert_field ei_mot_short = EI_INIT;
static expert_field ei_mot_body_size = EI_INIT;

static int mot_follow_tap = -1;
static int mot_eo_tap = -1;
static dissector_table_t media_type_table;
static reassembly_table mot_reassembly_table;

static const fragment_items mot_frag_items = {
  &ett_mot_segment,
  &ett_mot_segments,
  &hf_mot_segments,
  &hf_mot_segment,
  &hf_mot_segment_overlap,
  &hf_mot_segment_overlap_conflicts,
  &hf_mot_segment_multiple_tails,
  &hf_mot_segment_too_long_segment,
  &hf_mot_segment_error,
  &hf_mot_segment_count,
  &hf_mot_reassembled_in,
  &hf_mot_reassembled_length,
  &hf_mot_reassembled_data,
  "MOT segments"
};

/* EN 301 234 clause 6.2.1 / TS 101 756 table 17 */
static const value_string content_type_vals[] = {
	{ 0,	"General Data" },
	{ 1,	"Text" },
	{ 2,	"Image" },
	{ 3,	"Audio" },
	{ 4,	"Video" },
	{ 5,	"MOT transport" },
	{ 6,	"System" },
	{ 7,	"Application" },
	{ 0,	NULL }
};

/* TS 101 756 table 1 (character set of the ContentName) */
static const value_string charset_vals[] = {
	{ 0,	"Complete EBU Latin based repertoire" },
	{ 6,	"ISO/IEC 10646, UTF-16 BE (BMP)" },
	{ 15,	"ISO/IEC 10646, UTF-8" },
	{ 0,	NULL }
};

static const value_string pli_vals[] = {
	{ 0,	"no data field" },
	{ 1,	"1 byte data field" },
	{ 2,	"4 byte data field" },
	{ 3,	"variable length data field" },
	{ 0,	NULL }
};

/* Parameters of the MOT header extension: EN 301 234 V2.1.1 table 2, with
 * the older ones of V1.2.1 (some transmitters still send VersionNumber),
 * and SlideShow (TS 101 499). */
enum {
	MOT_PARAM_PERMIT_OUTDATED	= 0x01,
	MOT_PARAM_CREATION_TIME		= 0x02,
	MOT_PARAM_START_VALIDITY	= 0x03,
	MOT_PARAM_EXPIRE_TIME		= 0x04,
	MOT_PARAM_TRIGGER_TIME		= 0x05,
	MOT_PARAM_VERSION_NUMBER	= 0x06,
	MOT_PARAM_RETRANS_DISTANCE	= 0x07,
	MOT_PARAM_GROUP_REFERENCE	= 0x08,
	MOT_PARAM_EXPIRATION		= 0x09,
	MOT_PARAM_PRIORITY		= 0x0a,
	MOT_PARAM_LABEL			= 0x0b,
	MOT_PARAM_CONTENT_NAME		= 0x0c,
	MOT_PARAM_UNIQUE_BODY_VERSION	= 0x0d,
	MOT_PARAM_CONTENT_DESCRIPTION	= 0x0f,
	MOT_PARAM_MIME_TYPE		= 0x10,
	MOT_PARAM_COMPRESSION_TYPE	= 0x11,
	MOT_PARAM_CATEGORY_SLIDE_ID	= 0x25,
	MOT_PARAM_CATEGORY_TITLE	= 0x26,
	MOT_PARAM_CLICK_THROUGH_URL	= 0x27,
	MOT_PARAM_ALTERNATIVE_URL	= 0x28,
	MOT_PARAM_ALERT			= 0x29
};

static const value_string param_id_vals[] = {
	{ MOT_PARAM_PERMIT_OUTDATED,	"PermitOutdatedVersions" },
	{ MOT_PARAM_CREATION_TIME,	"CreationTime" },
	{ MOT_PARAM_START_VALIDITY,	"StartValidity" },
	{ MOT_PARAM_EXPIRE_TIME,	"ExpireTime" },
	{ MOT_PARAM_TRIGGER_TIME,	"TriggerTime" },
	{ MOT_PARAM_VERSION_NUMBER,	"VersionNumber" },
	{ MOT_PARAM_RETRANS_DISTANCE,	"RetransmissionDistance" },
	{ MOT_PARAM_GROUP_REFERENCE,	"GroupReference" },
	{ MOT_PARAM_EXPIRATION,		"Expiration" },
	{ MOT_PARAM_PRIORITY,		"Priority" },
	{ MOT_PARAM_LABEL,		"Label" },
	{ MOT_PARAM_CONTENT_NAME,	"ContentName" },
	{ MOT_PARAM_UNIQUE_BODY_VERSION, "UniqueBodyVersion" },
	{ MOT_PARAM_CONTENT_DESCRIPTION, "ContentDescription" },
	{ MOT_PARAM_MIME_TYPE,		"MimeType" },
	{ MOT_PARAM_COMPRESSION_TYPE,	"CompressionType" },
	{ 0x20,				"AdditionalHeader" },
	{ 0x21,				"ProfileSubset" },
	{ 0x23,				"CAInfo" },
	{ 0x24,				"CAReplacementObject" },
	{ MOT_PARAM_CATEGORY_SLIDE_ID,	"CategoryID/SlideID" },
	{ MOT_PARAM_CATEGORY_TITLE,	"CategoryTitle" },
	{ MOT_PARAM_CLICK_THROUGH_URL,	"ClickThroughURL" },
	{ MOT_PARAM_ALTERNATIVE_URL,	"AlternativeLocationURL" },
	{ MOT_PARAM_ALERT,		"Alert" },
	{ 0x3f,				"ApplicationSpecific" },
	{ 0,	NULL }
};

/* The electronic programme guide uses three SlideShow numbers for its own
 * parameters. Its objects have ContentType 7 (application). */
static const value_string epg_param_id_vals[] = {
	{ 0x25,	"ScopeStart" },
	{ 0x26,	"ScopeEnd" },
	{ 0x27,	"ScopeId" },
	{ 0,	NULL }
};

/* In the extension of a directory some ids set defaults for its objects. */
static const value_string dir_param_id_vals[] = {
	{ 0x00,	"SortedHeaderInformation" },
	{ MOT_PARAM_PERMIT_OUTDATED,	"DefaultPermitOutdatedVersions" },
	{ MOT_PARAM_EXPIRATION,		"DefaultExpiration" },
	{ 0x22,	"DirectoryIndex" },
	{ 0,	NULL }
};

/* Where a parameter is: in a directory's extension, or in the header of an
 * object with this ContentType. */
#define MOT_IN_DIRECTORY 0x100
#define MOT_TYPE_APPLICATION 7

/* What the parameters say about the object; packet scope strings. */
typedef struct {
  const char *name;        /* ContentName, or NULL */
  const char *mime;        /* MimeType, or NULL */
  bool compressed;         /* there is a CompressionType */
} mot_params_t;

static const value_string dg_type_vals[] = {
	{ 3,	"MOT header" },
	{ 4,	"MOT body" },
	{ 5,	"MOT body (scrambled)" },
	{ 6,	"MOT directory" },
	{ 7,	"MOT directory (compressed)" },
	{ 0,	NULL }
};

void
plugin_register(void)
{
  static proto_plugin plug;

  plug.register_protoinfo = proto_register_mot;
  plug.register_handoff = proto_reg_handoff_mot;
  proto_register_plugin(&plug);
}

uint32_t
plugin_describe(void)
{
  return WS_PLUGIN_DESC_DISSECTOR;
}

/* ------------------------------------------------------------------ */
/* Follow MOT Stream                                                   */
/*                                                                     */
/* The "stream" is the transport id. The tap gets a record for every   */
/* complete header, body or directory, in the frame that completed it; */
/* the header is the client side of the stream, the body or directory  */
/* the server side. For a body or directory still in progress it gets  */
/* what is there from its start up to the first missing segment, so    */
/* that an object cut off by the end of the capture is not lost.       */
/* ------------------------------------------------------------------ */

typedef enum {
  MOT_PART_HEADER,
  MOT_PART_BODY,
  MOT_PART_DIRECTORY
} mot_part_t;

/* What a MOT header says about its object. */
typedef struct {
  unsigned body_size;
  unsigned type, subtype;
  const char *name;        /* ContentName, or NULL */
  const char *mime;        /* MimeType, else from type and subtype; or NULL */
  bool compressed;         /* the body is compressed */
} mot_hdr_info_t;

/* What the tap listeners get, for Follow MOT Stream and Export Objects. */
typedef struct {
  unsigned stream;         /* DRM stream and packet id */
  unsigned packet_id;
  unsigned tid;
  mot_part_t part;
  bool scrambled;          /* body of data group type 5 */
  bool complete;           /* false: only the first len bytes */
  const uint8_t *data;
  unsigned len;
  const mot_hdr_info_t *hdr; /* of the object, or NULL if not known */
} mot_tap_data_t;

/* How a tap record relates to an object that a listener already has. */
typedef enum {
  MOT_OTHER,               /* something else */
  MOT_KNOWN,               /* the same, or less of it */
  MOT_GROWN                /* more of the same object */
} mot_compare_t;

static mot_compare_t
mot_compare(const uint8_t *have, unsigned have_len, bool have_complete, const mot_tap_data_t *fd)
{
  unsigned common = MIN(have_len, fd->len);

  if (common > 0 && memcmp(have, fd->data, common) != 0)
    return MOT_OTHER;
  if (have_complete) {
    if (fd->len > have_len || (fd->complete && fd->len != have_len))
      return MOT_OTHER;
    return MOT_KNOWN;
  }
  if (fd->complete)
    return fd->len >= have_len ? MOT_GROWN : MOT_OTHER;
  return fd->len > have_len ? MOT_GROWN : MOT_KNOWN;
}

/* p_add_proto_data() keys. File scope: the first transport id of the frame,
 * and from MOT_KEY_RESULT on a mot_result_t for each MOT data group in it.
 * Packet scope: the number of MOT data groups dissected so far. */
#define MOT_KEY_FIRST_TID 0
#define MOT_KEY_RESULT    1
#define MOT_KEY_DG_COUNT  0

static char *
mot_follow_index_filter(unsigned stream, unsigned sub_stream _U_)
{
  if (stream > 0xffff)
    return NULL;
  return ws_strdup_printf("mot.tid == %u", stream);
}

static char *
mot_follow_conv_filter(epan_dissect_t *edt _U_, packet_info *pinfo,
    unsigned *stream, unsigned *sub_stream)
{
  /* the transport id of the first MOT data group in the frame */
  void *p = p_get_proto_data(wmem_file_scope(), pinfo, proto_mot, MOT_KEY_FIRST_TID);

  if (p == NULL)
    return NULL;
  *stream = GPOINTER_TO_UINT(p) - 1;
  /* The GUI copies this into follow_info_t.substream_id, which is how the
   * tap listener learns the transport id (see mot_follow_wanted()). */
  if (sub_stream != NULL)
    *sub_stream = *stream;
  return mot_follow_index_filter(*stream, 0);
}

static char *
mot_follow_address_filter(address *src_addr _U_, address *dst_addr _U_,
    int src_port _U_, int dst_port _U_)
{
  /* MOT streams are only followed by transport id */
  return NULL;
}

static char *
mot_port_to_display(wmem_allocator_t *allocator, unsigned port)
{
  /* both "ports" hold the transport id */
  return wmem_strdup_printf(allocator, "%u", port);
}

static void
mot_follow_set_name(address *addr, const char *name)
{
  address tmp;

  free_address(addr);
  set_address(&tmp, AT_STRINGZ, (int)strlen(name) + 1, name);
  copy_address(addr, &tmp);
}

static const char *
mot_follow_server_name(const mot_tap_data_t *fd)
{
  if (fd->part == MOT_PART_DIRECTORY)
    return fd->complete ? "MOT directory" : "MOT directory (incomplete)";
  return fd->complete ? "MOT body" : "MOT body (incomplete)";
}

/* The display filter picks whole frames, and a frame can complete objects
 * of several transport ids. Only take those of the one followed: the GUI
 * hands it over as the sub-stream (mot_follow_conv_filter()), TShark only
 * as the filter (mot_follow_index_filter()). */
static bool
mot_follow_wanted(const follow_info_t *follow_info, unsigned tid)
{
  unsigned want;

  if (follow_info->substream_id != SUBSTREAM_UNUSED)
    return follow_info->substream_id == tid;
  if (follow_info->filter_out_filter != NULL &&
      sscanf(follow_info->filter_out_filter, "mot.tid == %u", &want) == 1)
    return want == tid;
  return true;
}

static tap_packet_status
mot_follow_tap_listener(void *tapdata, packet_info *pinfo,
    epan_dissect_t *edt _U_, const void *data, tap_flags_t flags _U_)
{
  follow_info_t *follow_info = (follow_info_t *)tapdata;
  const mot_tap_data_t *fd = (const mot_tap_data_t *)data;
  bool is_server = fd->part != MOT_PART_HEADER;
  follow_record_t *follow_record;
  GList *cur;

  if (!mot_follow_wanted(follow_info, fd->tid))
    return TAP_PACKET_DONT_REDRAW;

  if (follow_info->client_ip.type == AT_NONE) {
    mot_follow_set_name(&follow_info->client_ip, "MOT header");
    follow_info->client_port = fd->tid;
    follow_info->server_port = fd->tid;
  }
  if (follow_info->server_ip.type == AT_NONE)
    mot_follow_set_name(&follow_info->server_ip, "MOT body");

  /* A carousel sends the same object over and over: show each version of
   * the header and of the body once. A record of an object in progress grows
   * as more of it comes in. follow_record_t.seq, which is for TCP only,
   * says whether the record is complete. */
  for (cur = follow_info->payload; cur != NULL; cur = g_list_next(cur)) {
    unsigned have;

    follow_record = (follow_record_t *)cur->data;
    have = follow_record->data->len;
    if (follow_record->is_server != is_server)
      continue;
    switch (mot_compare(follow_record->data->data, have, follow_record->seq != 0, fd)) {
      case MOT_OTHER:
        continue;
      case MOT_KNOWN:
        return TAP_PACKET_DONT_REDRAW;
      case MOT_GROWN:
        break;
    }
    g_byte_array_append(follow_record->data, fd->data + have, fd->len - have);
    follow_info->bytes_written[is_server] += fd->len - have;
    follow_record->packet_num = pinfo->num;
    follow_record->abs_ts = pinfo->fd->abs_ts;
    follow_record->seq = fd->complete;
    if (is_server)
      mot_follow_set_name(&follow_info->server_ip, mot_follow_server_name(fd));
    return TAP_PACKET_DONT_REDRAW;
  }

  if (is_server)
    mot_follow_set_name(&follow_info->server_ip, mot_follow_server_name(fd));
  follow_record = g_new0(follow_record_t, 1);
  follow_record->is_server = is_server;
  follow_record->packet_num = pinfo->num;
  follow_record->seq = fd->complete;
  follow_record->abs_ts = pinfo->fd->abs_ts;
  follow_record->data = g_byte_array_sized_new(fd->len);
  g_byte_array_append(follow_record->data, fd->data, fd->len);

  follow_info->bytes_written[is_server] += fd->len;
  follow_info->payload = g_list_prepend(follow_info->payload, follow_record);
  return TAP_PACKET_DONT_REDRAW;
}

/* ------------------------------------------------------------------ */
/* File > Export Objects > MOT                                         */
/* ------------------------------------------------------------------ */

/* One MOT body in the export list. Wireshark only knows the first member,
 * and frees the whole with g_free(). */
typedef struct {
  export_object_entry_t eo;
  unsigned stream, packet_id, tid;
  bool complete;
  bool has_header;
  mot_hdr_info_t info;     /* info.name points to name, or is NULL */
  char name[256];
  char mime[128];          /* the same for info.mime */
} mot_eo_entry_t;

static void
mot_eo_set_header(mot_eo_entry_t *e, const mot_hdr_info_t *info)
{
  e->has_header = true;
  e->info = *info;
  if (info->name != NULL && info->name[0] != '\0') {
    (void)g_strlcpy(e->name, info->name, sizeof(e->name));
    ws_utf8_truncate(e->name, strlen(e->name));
    e->info.name = e->name;
  } else {
    e->info.name = NULL;
  }
  if (info->mime != NULL) {
    (void)g_strlcpy(e->mime, info->mime, sizeof(e->mime));
    ws_utf8_truncate(e->mime, strlen(e->mime));
    e->info.mime = e->mime;
  }
}

/* Fill in the texts from what is known about the object so far. */
static void
mot_eo_describe(mot_eo_entry_t *e)
{
  const char *mime = e->has_header ? e->info.mime : NULL;
  const char *ext = mime ? eo_ct2ext(mime) : NULL;
  GString *name = g_string_new(e->info.name);
  GString *host = g_string_new(NULL);

  if (e->info.name == NULL) {
    g_string_printf(name, "mot_%u", e->tid);
    if (ext != NULL)
      g_string_append_printf(name, ".%s", ext);
  }
  g_string_printf(host, "Stream %u, packet id %u, transport id %u",
      e->stream, e->packet_id, e->tid);
  if (!e->complete) {
    /* name.jpg -> name.incomplete.jpg, so it still opens as what it is */
    const char *dot = strrchr(name->str, '.');
    const char *slash = strrchr(name->str, '/');

    if (dot == NULL || dot == name->str || (slash != NULL && dot < slash))
      g_string_append(name, ".incomplete");
    else
      g_string_insert(name, dot - name->str, ".incomplete");
    if (e->has_header)
      g_string_append_printf(host, " (incomplete: %zu of %u bytes)",
          e->eo.payload_len, e->info.body_size);
    else
      g_string_append_printf(host, " (incomplete: first %zu bytes)", e->eo.payload_len);
  }

  g_free(e->eo.hostname);
  g_free(e->eo.content_type);
  g_free(e->eo.filename);
  e->eo.hostname = g_string_free(host, FALSE);
  e->eo.filename = g_string_free(name, FALSE);
  if (mime != NULL)
    e->eo.content_type = g_strdup(mime);
  else if (e->has_header)
    e->eo.content_type = ws_strdup_printf("MOT type %u/%u", e->info.type, e->info.subtype);
  else
    e->eo.content_type = g_strdup("unknown");
}

static tap_packet_status
mot_eo_packet(void *tapdata, packet_info *pinfo, epan_dissect_t *edt _U_,
    const void *data, tap_flags_t flags _U_)
{
  export_object_list_t *list = (export_object_list_t *)tapdata;
  const mot_tap_data_t *fd = (const mot_tap_data_t *)data;
  tap_packet_status status = TAP_PACKET_DONT_REDRAW;
  mot_eo_entry_t *e;
  int row;

  if (fd->part == MOT_PART_DIRECTORY || fd->scrambled)
    return status;

  for (row = 0; (e = (mot_eo_entry_t *)list->get_entry(list->gui_data, row)) != NULL; row++) {
    if (e->stream != fd->stream || e->packet_id != fd->packet_id || e->tid != fd->tid)
      continue;

    if (fd->part == MOT_PART_HEADER) {
      /* the capture started after the header of this body was sent */
      if (!e->has_header && fd->hdr != NULL) {
        mot_eo_set_header(e, fd->hdr);
        mot_eo_describe(e);
        status = TAP_PACKET_REDRAW;
      }
      continue;
    }

    switch (mot_compare(e->eo.payload_data, (unsigned)e->eo.payload_len, e->complete, fd)) {
      case MOT_OTHER:
        continue;
      case MOT_KNOWN:
        return status;
      case MOT_GROWN:
        e->eo.payload_data = (uint8_t *)g_realloc(e->eo.payload_data, fd->len);
        memcpy(e->eo.payload_data, fd->data, fd->len);
        e->eo.payload_len = fd->len;
        e->eo.pkt_num = pinfo->num;
        e->complete = fd->complete;
        if (!e->has_header && fd->hdr != NULL)
          mot_eo_set_header(e, fd->hdr);
        mot_eo_describe(e);
        return TAP_PACKET_REDRAW;
    }
  }
  if (fd->part == MOT_PART_HEADER || fd->len == 0)
    return status;

  e = g_new0(mot_eo_entry_t, 1);
  e->stream = fd->stream;
  e->packet_id = fd->packet_id;
  e->tid = fd->tid;
  e->complete = fd->complete;
  e->eo.pkt_num = pinfo->num;
  e->eo.payload_len = fd->len;
  e->eo.payload_data = (uint8_t *)g_memdup2(fd->data, fd->len);
  if (fd->hdr != NULL)
    mot_eo_set_header(e, fd->hdr);
  mot_eo_describe(e);
  list->add_entry(list->gui_data, &e->eo);
  return TAP_PACKET_REDRAW;
}

void
proto_register_mot(void)
{
  static hf_register_info hf_mot[] = {
    {&hf_ext_flag,
     {"Extension Flag", "mot.dg.extflag",
      FT_BOOLEAN, 8, NULL, 0x80,
      "Extension field presence", HFILL}
     },
    {&hf_crc_flag,
     {"CRC Flag", "mot.dg.crcflag",
      FT_BOOLEAN, 8, NULL, 0x40,
      "CRC presence", HFILL}
     },
    {&hf_seg_flag,
     {"Segment Flag", "mot.dg.segflag",
      FT_BOOLEAN, 8, NULL, 0x20,
      "Segmented", HFILL}
     },
    {&hf_ua_flag,
     {"User access flag", "mot.dg.uaflag",
      FT_BOOLEAN, 8, NULL, 0x10,
      "user access field presence", HFILL}
     },
    {&hf_data_group_type,
     {"data group type", "mot.dg.type",
      FT_UINT8, BASE_DEC, VALS(dg_type_vals), 0x0f,
      "type of data group", HFILL}
     },
    {&hf_ci,
     {"continuity index", "mot.dg.ci",
      FT_UINT8, BASE_DEC, NULL, 0xf0,
      "sequence no", HFILL}
     },
    {&hf_ri,
     {"repetition index", "mot.dg.ri",
      FT_UINT8, BASE_DEC, NULL, 0x0f,
      "repeat count", HFILL}
     },
    {&hf_ext_field,
     {"extension field", "mot.dg.ext",
      FT_UINT16, BASE_HEX, NULL, 0x00,
      "ext field", HFILL}
     },
    {&hf_segnum,
     {"Segment", "mot.dg.session.segment",
      FT_UINT16, BASE_DEC, NULL, 0x7fff,
      "segment number", HFILL}
     },
    {&hf_seglast,
     {"last", "mot.dg.session.last_segment",
      FT_BOOLEAN, 16, NULL, 0x8000,
      "last segment", HFILL}
     },
    {&hf_uafrfa,
     {"rfa", "mot.dg.uaf.rfa",
      FT_UINT8, BASE_HEX, NULL, 0xe0,
      "reserved", HFILL}
     },
    {&hf_uaftid_flag,
     {"tid flag", "mot.dg.uaf.tid_flag",
      FT_BOOLEAN, 8, NULL, 0x10,
      "transport id present flag", HFILL}
     },
    {&hf_uafli,
     {"length", "mot.dg.uaf.li",
      FT_UINT8, BASE_DEC, NULL, 0x0f,
      "uaf length", HFILL}
     },
    {&hf_uaftid,
     {"tid", "mot.dg.uaf.tid",
      FT_UINT16, BASE_HEX, NULL, 0,
      "transport id", HFILL}
     },
    {&hf_uafadr,
     {"address", "mot.dg.uaf.address",
      FT_BYTES, BASE_NONE, NULL, 0,
      "end user address field", HFILL}
     },
    {&hf_dg_data,
     {"data", "mot.dg.data",
      FT_BYTES, BASE_NONE, NULL, 0,
      "data field", HFILL}
     },
    {&hf_dg_crc,
     {"CRC", "mot.dg.crc",
      FT_UINT16, BASE_HEX, NULL, 0x00,
      "crc field", HFILL}
     },
    {&hf_dg_crc_ok,
     {"CRC OK", "mot.dg.crc_ok",
      FT_BOOLEAN, BASE_NONE, NULL, 0,
      "CRC OK", HFILL}
     },
    {&hf_dir_cf,
     {"compression flag", "mot.dir.cf",
      FT_BOOLEAN, 8, NULL, 0x80,
      "compression flag", HFILL}
     },
    {&hf_dir_size,
     {"size", "mot.dir.size",
      FT_UINT32, BASE_DEC, NULL, 0x3FFFFFFF,
      "directory size", HFILL}
     },
    {&hf_dir_no_objects,
     {"no of objects", "mot.dir.count",
      FT_UINT16, BASE_DEC, NULL, 0,
      "no of objects", HFILL}
     },
    {&hf_dir_period,
     {"period", "mot.dir.period",
      FT_UINT24, BASE_DEC, NULL, 0,
      "carousel period", HFILL}
     },
    {&hf_dir_segsize,
     {"segment size", "mot.dir.segsize",
      FT_UINT16, BASE_DEC, NULL, 0x1FFF,
      "segment size", HFILL}
     },
    {&hf_dir_ext_len,
     {"extension length", "mot.dir.extlen",
      FT_UINT16, BASE_DEC, NULL, 0,
      "extension length", HFILL}
     },
    {&hf_seg_rep,
     {"repetition count", "mot.segmentation.rep",
      FT_UINT16, BASE_DEC, NULL, 0xE000,
      "repetition count", HFILL}
     },
    {&hf_seg_size,
     {"segment size", "mot.segmentation.segsize",
      FT_UINT16, BASE_DEC, NULL, 0x1FFF,
      "segment size", HFILL}
     },
    {&hf_tid,
     {"Transport Id", "mot.tid",
      FT_UINT16, BASE_DEC_HEX, NULL, 0,
      "MOT transport id of the object (the stream that Follow MOT Stream follows)", HFILL}
     },
    {&hf_body,
     {"MOT body", "mot.body",
      FT_BYTES, BASE_NONE, NULL, 0,
      "reassembled MOT body", HFILL}
     },
    {&hf_compressed_dir,
     {"compressed MOT directory", "mot.dir.compressed",
      FT_BYTES, BASE_NONE, NULL, 0,
      "reassembled compressed MOT directory", HFILL}
     },
    {&hf_dir_entry_tid,
     {"Transport Id", "mot.dir.entry.tid",
      FT_UINT16, BASE_DEC_HEX, NULL, 0,
      "transport id of an object listed in the directory", HFILL}
     },
    {&hf_hdr_body_size,
     {"Body size", "mot.header.body_size",
      FT_UINT32, BASE_DEC, NULL, 0xFFFFFFF0,
      "BodySize", HFILL}
     },
    {&hf_hdr_header_size,
     {"Header size", "mot.header.header_size",
      FT_UINT24, BASE_DEC, NULL, 0x0FFF80,
      "HeaderSize", HFILL}
     },
    {&hf_hdr_content_type,
     {"Content type", "mot.header.content_type",
      FT_UINT16, BASE_DEC, VALS(content_type_vals), 0x7E00,
      "ContentType", HFILL}
     },
    {&hf_hdr_content_subtype,
     {"Content subtype", "mot.header.content_subtype",
      FT_UINT16, BASE_DEC, NULL, 0x01FF,
      "ContentSubType", HFILL}
     },
    {&hf_param_pli,
     {"PLI", "mot.param.pli",
      FT_UINT8, BASE_DEC, VALS(pli_vals), 0xC0,
      "parameter length indicator", HFILL}
     },
    {&hf_param_id,
     {"Parameter Id", "mot.param.id",
      FT_UINT8, BASE_HEX, VALS(param_id_vals), 0x3F,
      "ParamId", HFILL}
     },
    {&hf_param_time,
     {"Time", "mot.param.time",
      FT_ABSOLUTE_TIME, ABSOLUTE_TIME_UTC, NULL, 0,
      "Time in a parameter of a MOT header or directory", HFILL}
     },
    {&hf_param_value,
     {"Value", "mot.param.value",
      FT_UINT32, BASE_DEC, NULL, 0,
      "Number in a parameter of a MOT header or directory", HFILL}
     },
    {&hf_param_text,
     {"Text", "mot.param.text",
      FT_STRING, BASE_NONE, NULL, 0,
      "Text in a parameter of a MOT header or directory", HFILL}
     },
    {&hf_segs_received,
     {"Segments received so far", "mot.segments.received",
      FT_UINT32, BASE_DEC, NULL, 0,
      "Different segments of this MOT object up to this one", HFILL}
     },
    {&hf_segs_total,
     {"Segments in the object", "mot.segments.total",
      FT_UINT32, BASE_DEC, NULL, 0,
      "From the last segment, or from the body size in the MOT header", HFILL}
     },
    {&hf_param_len,
     {"Data field length", "mot.param.len",
      FT_UINT16, BASE_DEC, NULL, 0,
      "DataFieldLength", HFILL}
     },
    {&hf_param_data,
     {"Data field", "mot.param.data",
      FT_BYTES, BASE_NONE, NULL, 0,
      "DataField", HFILL}
     },
    {&hf_content_name_charset,
     {"Character set", "mot.header.content_name.charset",
      FT_UINT8, BASE_DEC, VALS(charset_vals), 0xF0,
      "character set indicator of the ContentName", HFILL}
     },
    {&hf_content_name,
     {"Content name", "mot.header.content_name",
      FT_STRING, BASE_NONE, NULL, 0,
      "ContentName", HFILL}
     },
    {&hf_from_directory,
     {"Header from the MOT directory", "mot.header.from_directory",
      FT_FRAMENUM, BASE_NONE, NULL, 0,
      "the frame that completed the MOT directory this header was taken from", HFILL}
     },
    {&hf_object,
     {"Reassembled MOT object", "mot.object",
      FT_NONE, BASE_NONE, NULL, 0,
      "A whole MOT object, in the frame that completed it", HFILL}
     },
    {&hf_object_tid,
     {"Transport Id", "mot.object.tid",
      FT_UINT16, BASE_DEC_HEX, NULL, 0,
      "Transport id of the reassembled MOT object", HFILL}
     },
    {&hf_object_name,
     {"Name", "mot.object.name",
      FT_STRING, BASE_NONE, NULL, 0,
      "ContentName of the reassembled MOT object", HFILL}
     },
    {&hf_object_size,
     {"Size", "mot.object.size",
      FT_UINT32, BASE_DEC, NULL, 0,
      "Size in bytes of the body of the reassembled MOT object", HFILL}
     },
    {&hf_header_in,
     {"Header in frame", "mot.header.in",
      FT_FRAMENUM, BASE_NONE, NULL, 0,
      "the frame that holds the MOT header of this object", HFILL}
     },
    {&hf_repeat_of,
     {"Repeat of the segment that completed the object in", "mot.repeat_of",
      FT_FRAMENUM, BASE_NONE, NULL, 0,
      "This segment was sent again after it had completed its MOT object", HFILL}
     },
    {&hf_mot_segments,
     {"MOT segments", "mot.segments",
      FT_NONE, BASE_NONE, NULL, 0, NULL, HFILL}
     },
    {&hf_mot_segment,
     {"MOT segment", "mot.segment",
      FT_FRAMENUM, BASE_NONE, NULL, 0, NULL, HFILL}
     },
    {&hf_mot_segment_overlap,
     {"Segment overlap", "mot.segment.overlap",
      FT_BOOLEAN, BASE_NONE, NULL, 0, "Segment overlaps with other segments", HFILL}
     },
    {&hf_mot_segment_overlap_conflicts,
     {"Conflicting data in segment overlap", "mot.segment.overlap.conflicts",
      FT_BOOLEAN, BASE_NONE, NULL, 0, NULL, HFILL}
     },
    {&hf_mot_segment_multiple_tails,
     {"Multiple last segments", "mot.segment.multiple_tails",
      FT_BOOLEAN, BASE_NONE, NULL, 0, "Several segments are marked last", HFILL}
     },
    {&hf_mot_segment_too_long_segment,
     {"Segment too long", "mot.segment.too_long_segment",
      FT_BOOLEAN, BASE_NONE, NULL, 0, "Segment runs past the end of the object", HFILL}
     },
    {&hf_mot_segment_error,
     {"Reassembly error", "mot.segment.error",
      FT_FRAMENUM, BASE_NONE, NULL, 0, NULL, HFILL}
     },
    {&hf_mot_segment_count,
     {"Segment count", "mot.segment.count",
      FT_UINT32, BASE_DEC, NULL, 0, NULL, HFILL}
     },
    {&hf_mot_reassembled_in,
     {"Reassembled in", "mot.reassembled.in",
      FT_FRAMENUM, BASE_NONE, NULL, 0, "The MOT object is complete in this frame", HFILL}
     },
    {&hf_mot_reassembled_length,
     {"Reassembled length", "mot.reassembled.length",
      FT_UINT32, BASE_DEC, NULL, 0, NULL, HFILL}
     },
    {&hf_mot_reassembled_data,
     {"Reassembled data", "mot.reassembled.data",
      FT_BYTES, BASE_NONE, NULL, 0, NULL, HFILL}
     }
    };

  static ei_register_info ei[] = {
    { &ei_mot_bad_length,
      { "mot.bad_length", PI_MALFORMED, PI_ERROR,
        "Length field does not fit the data group", EXPFILL }},
    { &ei_mot_short,
      { "mot.short", PI_PROTOCOL, PI_WARN,
        "MOT header or directory is shorter than it says", EXPFILL }},
    { &ei_mot_body_size,
      { "mot.body_size_mismatch", PI_PROTOCOL, PI_WARN,
        "The MOT body does not have the size its header gives", EXPFILL }}
  };

  /* Setup protocol subtree array */
  static int *ett[] = {
    &ett_mot,
    &ett_mot_dg,
    &ett_mot_session,
    &ett_mot_dir,
    &ett_mot_header,
    &ett_mot_param,
    &ett_mot_dir_entry,
    &ett_mot_segment,
    &ett_mot_segments,
    &ett_mot_object
  };
  expert_module_t *expert_mot;

  proto_mot = proto_register_protocol("Multimedia Object Transfer",
      "MOT", "mot");

  proto_register_field_array(proto_mot, hf_mot, array_length(hf_mot));
  proto_register_subtree_array(ett, array_length(ett));
  expert_mot = expert_register_protocol(proto_mot);
  expert_register_field_array(expert_mot, ei, array_length(ei));

  /* Keyed by the DCP flow (addresses and ports) and mot_reasm_id(). */
  reassembly_table_register(&mot_reassembly_table,
      &addresses_ports_reassembly_table_functions);

  mot_follow_tap = register_tap("mot_follow");
  register_follow_stream(proto_mot, "mot_follow", mot_follow_conv_filter,
      mot_follow_index_filter, mot_follow_address_filter, mot_port_to_display,
      mot_follow_tap_listener, NULL, NULL);
  mot_eo_tap = register_export_object(proto_mot, mot_eo_packet, NULL);
}

void
proto_reg_handoff_mot(void)
{
  media_type_table = find_dissector_table("media_type");

  /* The list comes from the drm-di plugin. Without it there is nothing
   * to attach to, and heur_dissector_add() would report a dissector bug. */
  if (find_heur_dissector_list("drm-packet-mode") == NULL) {
    ws_info("MOT: the drm-di plugin is not loaded, MOT over DRM packet mode is not available");
    return;
  }
  heur_dissector_add("drm-packet-mode", dissect_mot,
      "MOT over DRM packet mode", "mot_drm_packet_mode", proto_mot, HEURISTIC_ENABLE);
}

/* Parsed data group headers (EN 300 401 clause 5.3.3), checked before
 * anything is added to the tree so the heuristic can say no cleanly. */
typedef struct {
  bool extflag, crcflag, segflag, uaflag;
  uint8_t dgtype, ci, ri;
  bool last;
  unsigned segnum;
  bool has_tid;
  unsigned tid;
  unsigned uaf_len;        /* user access field length (li) */
  unsigned seg_hdr_offset; /* MOT segmentation header */
  unsigned data_offset;    /* segment data */
  unsigned data_len;
  unsigned seg_size;       /* from the segmentation header */
} mot_dg_t;

static bool
parse_data_group(tvbuff_t *tvb, packet_info *pinfo, mot_dg_t *dg)
{
  unsigned len = tvb_captured_length(tvb);
  unsigned offset = 2;
  uint8_t h0, h1;

  if (len < 2)
    return false;
  h0 = tvb_get_uint8(tvb, 0);
  h1 = tvb_get_uint8(tvb, 1);
  memset(dg, 0, sizeof(*dg));
  dg->extflag = (h0 & 0x80) != 0;
  dg->crcflag = (h0 & 0x40) != 0;
  dg->segflag = (h0 & 0x20) != 0;
  dg->uaflag = (h0 & 0x10) != 0;
  dg->dgtype = h0 & 0x0f;
  dg->ci = h1 >> 4;
  dg->ri = h1 & 0x0f;

  /* MOT uses data group types 3-7, always segmented and always with a
   * transport id in the user access field. */
  if (dg->dgtype < 3 || dg->dgtype > 7 || !dg->segflag || !dg->uaflag)
    return false;
  if (dg->extflag)
    offset += 2;
  if (offset + 3 > len)
    return false;
  dg->last = (tvb_get_uint8(tvb, offset) & 0x80) != 0;
  dg->segnum = tvb_get_ntohs(tvb, offset) & 0x7fff;
  offset += 2;
  {
    uint8_t uah = tvb_get_uint8(tvb, offset);
    dg->has_tid = (uah & 0x10) != 0;
    dg->uaf_len = uah & 0x0f;
    if (!dg->has_tid || dg->uaf_len < 2)
      return false;
    offset++;
    if (offset + dg->uaf_len > len)
      return false;
    dg->tid = tvb_get_ntohs(tvb, offset);
    offset += dg->uaf_len;
  }
  dg->seg_hdr_offset = offset;
  if (offset + 2 + (dg->crcflag ? 2u : 0u) > len)
    return false;
  dg->seg_size = tvb_get_ntohs(tvb, offset) & 0x1fff;
  dg->data_offset = offset + 2;
  dg->data_len = len - dg->data_offset - (dg->crcflag ? 2 : 0);

  if (dg->crcflag) {
    /* CRC over the whole data group (CCITT, inverted, as DRM packets) */
    const uint8_t *buf = (const uint8_t *)tvb_memdup(pinfo->pool, tvb, 0, len);
    return crc_drm((const char *)buf, len, 16, 0x11021, 1) == 0xe2f0;
  }
  /* no CRC to go by: the segment size must match */
  return dg->seg_size == dg->data_len;
}

/* The time format of EN 301 234 clause 6.2.4.1: validity flag (1 bit), MJD
 * (17), rfu (2), UTC flag (1), hours (5), minutes (6) and, if the UTC flag
 * is set, seconds (6) and milliseconds (10). */
static void
dissect_param_time(tvbuff_t *tvb, packet_info *pinfo, proto_tree *ptree, proto_item *ti,
    unsigned offset, unsigned len, uint8_t param_id)
{
  uint32_t v = tvb_get_ntohl(tvb, offset);
  nstime_t t;

  /* an Expiration with the last date there is means never */
  if ((v & 0x80000000) == 0 ||
      (param_id == MOT_PARAM_EXPIRATION && ((v >> 14) & 0x1ffff) == 0x1ffff)) {
    const char *text = (v & 0x80000000) == 0 ? "now" : "never";

    proto_tree_add_bytes_format_value(ptree, hf_param_data, tvb, offset, len, NULL, "%s", text);
    proto_item_append_text(ti, ": %s", text);
    return;
  }
  /* MJD 40587 is 1970-01-01 */
  t.secs = ((time_t)((v >> 14) & 0x1ffff) - 40587) * 86400 +
      (time_t)((v >> 6) & 0x1f) * 3600 + (time_t)(v & 0x3f) * 60;
  t.nsecs = 0;
  if ((v & 0x800) != 0 && len >= 6) {
    uint16_t sec = tvb_get_ntohs(tvb, offset + 4);

    t.secs += sec >> 10;
    t.nsecs = (sec & 0x3ff) * 1000000;
    if (t.nsecs >= 1000000000) {   /* 10 bits can say up to 1023 ms */
      t.nsecs -= 1000000000;
      t.secs++;
    }
  }
  proto_tree_add_time(ptree, hf_param_time, tvb, offset, len, &t);
  proto_item_append_text(ti, ": %s",
      abs_time_to_str(pinfo->pool, &t, ABSOLUTE_TIME_UTC, true));
}

/* The data field, of len > 0 bytes, of any parameter but ContentName. One
 * that does not have the length its definition gives is shown as bytes. */
static void
dissect_param_data(tvbuff_t *tvb, packet_info *pinfo, proto_tree *ptree, proto_item *ti,
    unsigned offset, unsigned len, uint8_t param_id, unsigned where, mot_params_t *out)
{
  const uint8_t *str = NULL;
  const char *text = NULL;
  uint32_t v = 0;

  if (len == 1)
    v = tvb_get_uint8(tvb, offset);
  else if (len == 2)
    v = tvb_get_ntohs(tvb, offset);
  else if (len == 4)
    v = tvb_get_ntohl(tvb, offset);

  if (where == MOT_TYPE_APPLICATION && try_val_to_str(param_id, epg_param_id_vals) != NULL) {
    proto_tree_add_item(ptree, hf_param_data, tvb, offset, len, ENC_NA);
    return;
  }

  switch (param_id) {
    case MOT_PARAM_CREATION_TIME:
    case MOT_PARAM_START_VALIDITY:
    case MOT_PARAM_EXPIRE_TIME:
    case MOT_PARAM_TRIGGER_TIME:
    case MOT_PARAM_EXPIRATION:
      if (len == 4 || len == 6) {
        dissect_param_time(tvb, pinfo, ptree, ti, offset, len, param_id);
        return;
      }
      if (param_id == MOT_PARAM_EXPIRATION && len == 1 && (v & 0x3f) != 0) {
        static const unsigned minutes[4] = { 2, 30, 2 * 60, 24 * 60 };
        unsigned m = (v & 0x3f) * minutes[v >> 6];

        text = wmem_strdup_printf(pinfo->pool, "%u days %u h %u min after the directory was last received",
            m / (24 * 60), m / 60 % 24, m % 60);
      }
      break;

    case MOT_PARAM_PERMIT_OUTDATED:
      if (len == 1)
        text = v ? "older versions may be used" : "only the current version may be used";
      break;

    case MOT_PARAM_VERSION_NUMBER:
      if (len == 1)
        text = wmem_strdup_printf(pinfo->pool, "%u", v);
      break;

    case MOT_PARAM_PRIORITY:
      if (len == 1)
        text = wmem_strdup_printf(pinfo->pool, "%u (0 is the highest)", v);
      break;

    case MOT_PARAM_RETRANS_DISTANCE:
      if (len == 4) {
        v &= 0xffffff;
        text = wmem_strdup_printf(pinfo->pool, "%u.%u s", v / 10, v % 10);
      }
      break;

    case MOT_PARAM_UNIQUE_BODY_VERSION:
      if (len == 4)
        text = wmem_strdup_printf(pinfo->pool, "0x%08x", v);
      break;

    case MOT_PARAM_COMPRESSION_TYPE:
      out->compressed = true;
      if (len == 1)
        text = wmem_strdup_printf(pinfo->pool, "%u", v);
      break;

    case MOT_PARAM_CATEGORY_SLIDE_ID:
      if (len == 2)
        text = wmem_strdup_printf(pinfo->pool, "category %u, slide %u", v >> 8, v & 0xff);
      break;

    case MOT_PARAM_ALERT:
      if (len == 1)
        text = v == 1 ? "emergency warning" : wmem_strdup_printf(pinfo->pool, "reserved (%u)", v);
      break;

    case MOT_PARAM_MIME_TYPE:
    case MOT_PARAM_CATEGORY_TITLE:
    case MOT_PARAM_CLICK_THROUGH_URL:
    case MOT_PARAM_ALTERNATIVE_URL:
      proto_tree_add_item_ret_string(ptree, hf_param_text, tvb, offset, len,
          ENC_UTF_8, pinfo->pool, &str);
      proto_item_append_text(ti, ": %s", str);
      if (param_id == MOT_PARAM_MIME_TYPE)
        out->mime = (const char *)str;
      return;
  }

  if (text != NULL) {
    proto_tree_add_uint_format_value(ptree, hf_param_value, tvb, offset, len, v, "%s", text);
    proto_item_append_text(ti, ": %s", text);
  } else {
    proto_tree_add_item(ptree, hf_param_data, tvb, offset, len, ENC_NA);
  }
}

/* One header or directory extension parameter (EN 301 234 clause 6.2).
 * Returns the offset after it, or 0 if it runs past end. *name is set to
 * the ContentName, if this is one. */
static unsigned
dissect_param(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree,
    unsigned start, unsigned end, unsigned where, mot_params_t *out)
{
  unsigned offset = start;
  uint8_t pli = tvb_get_uint8(tvb, offset) >> 6;
  uint8_t param_id = tvb_get_uint8(tvb, offset) & 0x3f;
  unsigned data_len = 0, len_len = 0;
  proto_item *ti;
  proto_tree *ptree;

  switch (pli) {
    case 0:
      data_len = 0;
      break;
    case 1:
      data_len = 1;
      break;
    case 2:
      data_len = 4;
      break;
    case 3:
      if (offset + 2 > end)
        return 0;
      data_len = tvb_get_uint8(tvb, offset + 1);
      len_len = 1;
      if (data_len & 0x80) {
        if (offset + 3 > end)
          return 0;
        data_len = tvb_get_ntohs(tvb, offset + 1) & 0x7fff;
        len_len = 2;
      }
      break;
  }
  if (offset + 1 + len_len + data_len > end)
    return 0;

  {
    const char *pname = NULL;

    if (where == MOT_IN_DIRECTORY)
      pname = try_val_to_str(param_id, dir_param_id_vals);
    else if (where == MOT_TYPE_APPLICATION)
      pname = try_val_to_str(param_id, epg_param_id_vals);
    if (pname == NULL)
      pname = try_val_to_str(param_id, param_id_vals);
    ptree = proto_tree_add_subtree_format(tree, tvb, offset, 1 + len_len + data_len,
        ett_mot_param, &ti, "Parameter 0x%02x%s%s%s, %u byte value", param_id,
        pname ? " (" : "", pname ? pname : "", pname ? ")" : "", data_len);
  }
  proto_tree_add_item(ptree, hf_param_pli, tvb, offset, 1, ENC_BIG_ENDIAN);
  proto_tree_add_item(ptree, hf_param_id, tvb, offset, 1, ENC_BIG_ENDIAN);
  offset++;
  if (len_len > 0) {
    proto_tree_add_uint(ptree, hf_param_len, tvb, offset, len_len, data_len);
    offset += len_len;
  }
  if (param_id == MOT_PARAM_CONTENT_NAME && data_len >= 1) {
    uint8_t charset = tvb_get_uint8(tvb, offset) >> 4;
    unsigned enc;
    const uint8_t *str = NULL;

    /* EBU Latin is shown as ASCII: they agree on most printable characters */
    switch (charset) {
      case 6:
        enc = ENC_UCS_2 | ENC_BIG_ENDIAN;
        break;
      case 15:
        enc = ENC_UTF_8;
        break;
      default:
        enc = ENC_ASCII;
        break;
    }
    proto_tree_add_item(ptree, hf_content_name_charset, tvb, offset, 1, ENC_BIG_ENDIAN);
    proto_tree_add_item_ret_string(ptree, hf_content_name, tvb, offset + 1, data_len - 1,
        enc, pinfo->pool, &str);
    proto_item_append_text(ti, ": %s", str);
    out->name = (const char *)str;
  } else if (data_len > 0) {
    dissect_param_data(tvb, pinfo, ptree, ti, offset, data_len, param_id, where, out);
  }
  return offset + data_len;
}

static void
dissect_params(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, proto_item *ti,
    unsigned offset, unsigned end, unsigned where, mot_params_t *out)
{
  while (offset < end) {
    unsigned next = dissect_param(tvb, pinfo, tree, offset, end, where, out);
    if (next == 0) {
      expert_add_info_format(pinfo, ti, &ei_mot_short,
          "Parameter at offset %u runs past the end of the extension", offset);
      return;
    }
    offset = next;
  }
}

/* HeaderSize of the header core at offset (EN 301 234 clause 6.1) */
static unsigned
mot_header_size(tvbuff_t *tvb, unsigned offset)
{
  return (tvb_get_ntoh24(tvb, offset + 3) >> 7) & 0x1fff;
}

/* MOT header: header core and header extension. avail is how many bytes
 * the header may take. Returns the ContentName, or NULL. */
static const char *
dissect_mot_header(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree,
    unsigned offset, unsigned avail, const char *title)
{
  proto_item *ti;
  proto_tree *htree;
  unsigned header_size, len;
  mot_params_t out = { NULL, NULL, false };

  if (avail < 7) {
    ti = proto_tree_add_subtree(tree, tvb, offset, avail, ett_mot_header, NULL, title);
    expert_add_info_format(pinfo, ti, &ei_mot_short,
        "Only %u bytes, a MOT header core takes 7", avail);
    return NULL;
  }
  header_size = mot_header_size(tvb, offset);
  len = header_size;
  if (len < 7 || len > avail)
    len = avail;
  htree = proto_tree_add_subtree(tree, tvb, offset, len, ett_mot_header, &ti, title);
  proto_tree_add_item(htree, hf_hdr_body_size, tvb, offset, 4, ENC_BIG_ENDIAN);
  proto_tree_add_item(htree, hf_hdr_header_size, tvb, offset + 3, 3, ENC_BIG_ENDIAN);
  proto_tree_add_item(htree, hf_hdr_content_type, tvb, offset + 5, 2, ENC_BIG_ENDIAN);
  proto_tree_add_item(htree, hf_hdr_content_subtype, tvb, offset + 5, 2, ENC_BIG_ENDIAN);
  if (header_size < 7 || header_size > avail)
    expert_add_info_format(pinfo, ti, &ei_mot_short,
        "HeaderSize is %u, but %u bytes are there", header_size, avail);
  dissect_params(tvb, pinfo, htree, ti, offset + 7, offset + len,
      (tvb_get_ntohs(tvb, offset + 5) >> 9) & 0x3f, &out);
  if (out.name != NULL)
    proto_item_append_text(ti, ", %s", out.name);
  return out.name;
}

/* MOT directory (EN 301 234 clause 7.2.2). Without the whole directory
 * (segment 0 of a directory not yet reassembled) only its header is shown. */
static void
dissect_directory(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, bool complete)
{
  unsigned len = tvb_captured_length(tvb);
  unsigned offset = 0;
  unsigned ext_len, end, objects, i;
  mot_params_t out = { NULL, NULL, false };
  proto_item *ti;
  proto_tree *dir_tree;

  dir_tree = proto_tree_add_subtree(tree, tvb, 0, -1, ett_mot_dir, &ti, "MOT Directory");
  if (len < 13) {
    if (complete)
      expert_add_info_format(pinfo, ti, &ei_mot_short,
          "Only %u bytes, the directory header takes 13", len);
    return;
  }
  proto_tree_add_item(dir_tree, hf_dir_cf, tvb, offset, 1, ENC_BIG_ENDIAN);
  proto_tree_add_item(dir_tree, hf_dir_size, tvb, offset, 4, ENC_BIG_ENDIAN);
  offset += 4;
  proto_tree_add_item(dir_tree, hf_dir_no_objects, tvb, offset, 2, ENC_BIG_ENDIAN);
  objects = tvb_get_ntohs(tvb, offset);
  offset += 2;
  proto_tree_add_item(dir_tree, hf_dir_period, tvb, offset, 3, ENC_BIG_ENDIAN);
  offset += 3;
  proto_tree_add_item(dir_tree, hf_dir_segsize, tvb, offset, 2, ENC_BIG_ENDIAN);
  offset += 2;
  proto_tree_add_item(dir_tree, hf_dir_ext_len, tvb, offset, 2, ENC_BIG_ENDIAN);
  ext_len = tvb_get_ntohs(tvb, offset);
  offset += 2;
  end = offset + ext_len;
  if (end > len) {
    if (complete)
      expert_add_info_format(pinfo, ti, &ei_mot_short,
          "Directory extension of %u bytes, but %u are left", ext_len, len - offset);
    end = len;
  }
  dissect_params(tvb, pinfo, dir_tree, ti, offset, end, MOT_IN_DIRECTORY, &out);
  if (!complete)
    return;

  offset = end;
  for (i = 0; i < objects; i++) {
    unsigned tid, header_size;
    proto_item *ei;
    proto_tree *etree;
    const char *name;

    if (offset + 2 + 7 > len) {
      expert_add_info_format(pinfo, ti, &ei_mot_short,
          "The directory lists %u objects, but holds only %u", objects, i);
      return;
    }
    tid = tvb_get_ntohs(tvb, offset);
    header_size = mot_header_size(tvb, offset + 2);
    etree = proto_tree_add_subtree_format(dir_tree, tvb, offset, 2, ett_mot_dir_entry, &ei,
        "Object, transport id %u", tid);
    proto_tree_add_item(etree, hf_dir_entry_tid, tvb, offset, 2, ENC_BIG_ENDIAN);
    name = dissect_mot_header(tvb, pinfo, etree, offset + 2, len - offset - 2, "MOT Header");
    if (name != NULL)
      proto_item_append_text(ei, ", %s", name);
    if (header_size < 7 || offset + 2 + header_size > len)
      return;   /* dissect_mot_header() has said why */
    proto_item_set_len(ei, 2 + header_size);
    offset += 2 + header_size;
  }
}

/* The header of an object, from a MOT header or a MOT directory. */
typedef struct {
  unsigned tid;
  const uint8_t *hdr;      /* header core + extension */
  unsigned hdr_len;
  uint32_t frame;          /* frame that completed the header or directory */
  mot_hdr_info_t info;
} mot_dir_entry_t;

/* ContentType and ContentSubType (TS 101 756 table 17) as a MIME type */
static const char *
mot_mime_type(unsigned type, unsigned subtype)
{
  switch (type << 9 | subtype) {
    case 1 << 9 | 0:
    case 1 << 9 | 1:
      return "text/plain";
    case 1 << 9 | 2:
      return "text/html";
    case 2 << 9 | 0:
      return "image/gif";
    case 2 << 9 | 1:
      return "image/jpeg";
    case 2 << 9 | 2:
      return "image/bmp";
    case 2 << 9 | 3:
      return "image/png";
    default:
      return NULL;
  }
}

/* Keep the header of len (at least 7) bytes at offset. */
static mot_dir_entry_t *
mot_keep_header(tvbuff_t *tvb, packet_info *pinfo, unsigned offset, unsigned len, unsigned tid)
{
  mot_dir_entry_t *e = wmem_new0(wmem_file_scope(), mot_dir_entry_t);
  tvbuff_t *hdr_tvb = tvb_new_subset_length(tvb, offset, len);
  mot_params_t out = { NULL, NULL, false };
  unsigned pos = 7;

  e->tid = tid;
  e->hdr = (const uint8_t *)tvb_memdup(wmem_file_scope(), hdr_tvb, 0, len);
  e->hdr_len = len;
  e->frame = pinfo->num;
  e->info.body_size = tvb_get_ntohl(hdr_tvb, 0) >> 4;
  e->info.type = (tvb_get_ntohs(hdr_tvb, 5) >> 9) & 0x3f;
  e->info.subtype = tvb_get_ntohs(hdr_tvb, 5) & 0x1ff;
  while (pos != 0 && pos < len)
    pos = dissect_param(hdr_tvb, pinfo, NULL, pos, len, e->info.type, &out);
  e->info.name = out.name ? wmem_strdup(wmem_file_scope(), out.name) : NULL;
  if (out.mime != NULL && out.mime[0] != '\0')
    e->info.mime = wmem_ascii_strdown(wmem_file_scope(), out.mime, -1);
  else
    e->info.mime = mot_mime_type(e->info.type, e->info.subtype);
  e->info.compressed = out.compressed;
  return e;
}

/* The headers of the objects in a complete, uncompressed directory:
 * transport id -> mot_dir_entry_t. */
static wmem_map_t *
mot_directory_entries(tvbuff_t *tvb, packet_info *pinfo)
{
  unsigned len = tvb_captured_length(tvb);
  unsigned offset, objects, i;
  wmem_map_t *map;

  if (len < 13 || (tvb_get_uint8(tvb, 0) & 0x80) != 0)
    return NULL;
  objects = tvb_get_ntohs(tvb, 4);
  offset = 13 + tvb_get_ntohs(tvb, 11);
  map = wmem_map_new(wmem_file_scope(), g_direct_hash, g_direct_equal);
  for (i = 0; i < objects; i++) {
    unsigned tid, header_size;

    if (offset + 2 + 7 > len)
      break;
    tid = tvb_get_ntohs(tvb, offset);
    header_size = mot_header_size(tvb, offset + 2);
    if (header_size < 7 || offset + 2 + header_size > len)
      break;
    wmem_map_insert(map, GUINT_TO_POINTER(tid),
        mot_keep_header(tvb, pinfo, offset + 2, header_size, tid));
    offset += 2 + header_size;
  }
  return map;
}

/* The segment that completed an object, to know it again when it is
 * repeated right afterwards. */
typedef struct {
  unsigned segnum;
  unsigned len;
  const uint8_t *data;
  uint32_t frame;
} mot_completed_t;

/* First-pass state of one DCP flow. */
typedef struct {
  /* the last complete MOT directory in each packet mode stream and packet id */
  wmem_map_t *dir[4][4];
  /* header mode: mot_reasm_id() of the header -> its mot_dir_entry_t */
  wmem_map_t *headers;
  /* mot_reasm_id() -> mot_completed_t, until another segment comes */
  wmem_map_t *completed;
} mot_conv_t;

/* What the first pass found out about one MOT data group. */
typedef struct {
  bool complete;               /* completed its object */
  uint32_t repeat_of;          /* frame of the segment it repeats, or 0 */
  const mot_dir_entry_t *hdr;  /* the header that goes with this body */
  bool hdr_from_dir;
  wmem_map_t *dir;             /* the objects in this directory */
  unsigned received;           /* not complete: different segments so far, */
  unsigned total;              /* and in all, 0 if not known yet */
  const uint8_t *obj;          /* the object, if it is complete */
  unsigned len;
} mot_result_t;

static mot_conv_t *
get_mot_conv(packet_info *pinfo)
{
  conversation_t *conv = find_or_create_conversation(pinfo);
  mot_conv_t *mc = (mot_conv_t *)conversation_get_proto_data(conv, proto_mot);

  if (mc == NULL) {
    mc = wmem_new0(wmem_file_scope(), mot_conv_t);
    mc->headers = wmem_map_new(wmem_file_scope(), g_direct_hash, g_direct_equal);
    mc->completed = wmem_map_new(wmem_file_scope(), g_direct_hash, g_direct_equal);
    conversation_add_proto_data(conv, proto_mot, mc);
  }
  return mc;
}

/* Reassembly id: which MOT object of the flow a segment belongs to. */
static uint32_t
mot_reasm_id(unsigned stream, unsigned packet_id, unsigned dgtype, unsigned tid)
{
  return (stream << 22) | (packet_id << 20) | (dgtype << 16) | tid;
}

static void
mot_tap_queue(packet_info *pinfo, const mot_dg_t *dg, unsigned stream, unsigned packet_id,
    mot_part_t part, bool complete, const uint8_t *data, unsigned len, const mot_hdr_info_t *hdr)
{
  mot_tap_data_t *fd = wmem_new(pinfo->pool, mot_tap_data_t);

  fd->stream = stream;
  fd->packet_id = packet_id;
  fd->tid = dg->tid;
  fd->part = part;
  fd->scrambled = part == MOT_PART_BODY && dg->dgtype == 5;
  fd->complete = complete;
  fd->data = data;
  fd->len = len;
  fd->hdr = hdr;
  if (have_tap_listener(mot_follow_tap))
    tap_queue_packet(mot_follow_tap, pinfo, fd);
  if (have_tap_listener(mot_eo_tap))
    tap_queue_packet(mot_eo_tap, pinfo, fd);
}

/* Export Objects: an object in a directory, whose body may have been
 * complete before the directory was. */
typedef struct {
  packet_info *pinfo;
  unsigned stream, packet_id;
} mot_dir_tap_t;

static void
mot_dir_tap_entry(void *key _U_, void *value, void *user_data)
{
  const mot_dir_entry_t *e = (const mot_dir_entry_t *)value;
  const mot_dir_tap_t *t = (const mot_dir_tap_t *)user_data;
  mot_tap_data_t *fd = wmem_new0(t->pinfo->pool, mot_tap_data_t);

  fd->stream = t->stream;
  fd->packet_id = t->packet_id;
  fd->tid = e->tid;
  fd->part = MOT_PART_HEADER;
  fd->complete = true;
  fd->data = e->hdr;
  fd->len = e->hdr_len;
  fd->hdr = &e->info;
  tap_queue_packet(mot_eo_tap, t->pinfo, fd);
}

/* Let Wireshark's own dissectors (JPEG, PNG, GIF) show a picture. */
static void
dissect_body_image(tvbuff_t *obj_tvb, packet_info *pinfo, proto_tree *obj_tree, const char *mime)
{
  bool protocol, info;

  if (media_type_table == NULL || mime == NULL || strncmp(mime, "image/", 6) != 0)
    return;

  /* the packet list goes on showing the MOT data group */
  protocol = col_get_writable(pinfo->cinfo, COL_PROTOCOL);
  info = col_get_writable(pinfo->cinfo, COL_INFO);
  col_set_writable(pinfo->cinfo, COL_PROTOCOL, false);
  col_set_writable(pinfo->cinfo, COL_INFO, false);
  /* a broken picture must not stop the decode of the rest of the frame */
  TRY {
    dissector_try_string_with_data(media_type_table, mime, obj_tvb, pinfo, obj_tree, true, NULL);
  }
  CATCH_NONFATAL_ERRORS {
    show_exception(obj_tvb, pinfo, obj_tree, EXCEPT_CODE, GET_MESSAGE);
  }
  ENDTRY;
  col_set_writable(pinfo->cinfo, COL_PROTOCOL, protocol);
  col_set_writable(pinfo->cinfo, COL_INFO, info);
}

/* A whole MOT object, that is a complete body with its header if that is
 * known. Like a reassembled IP datagram, it gets an entry of its own at the
 * top level of the packet details, and its own tab in the packet bytes. */
static void
dissect_body_object(tvbuff_t *obj_tvb, packet_info *pinfo, proto_tree *mot_tree,
    const mot_dg_t *dg, unsigned stream, unsigned packet_id, const mot_result_t *res)
{
  const mot_dir_entry_t *e = res->hdr;
  const char *name = e ? e->info.name : NULL;
  fragment_head *head;
  proto_tree *obj_tree;
  proto_item *obj_ti, *ti;

  obj_ti = proto_tree_add_item(proto_tree_get_root(mot_tree), hf_object, obj_tvb, 0, res->len, ENC_NA);
  proto_item_append_text(obj_ti, ", Transport Id: %u, %s%s%u bytes%s", dg->tid,
      name ? name : "", name ? ", " : "", res->len, dg->dgtype == 5 ? ", scrambled" : "");
  obj_tree = proto_item_add_subtree(obj_ti, ett_mot_object);
  ti = proto_tree_add_uint(obj_tree, hf_object_tid, obj_tvb, 0, 0, dg->tid);
  proto_item_set_generated(ti);
  if (name != NULL) {
    ti = proto_tree_add_string(obj_tree, hf_object_name, obj_tvb, 0, 0, name);
    proto_item_set_generated(ti);
  }
  ti = proto_tree_add_uint(obj_tree, hf_object_size, obj_tvb, 0, 0, res->len);
  proto_item_set_generated(ti);
  if (e != NULL && e->info.body_size != res->len)
    expert_add_info_format(pinfo, ti, &ei_mot_body_size,
        "The MOT body has %u bytes, but its header (frame %u) says %u",
        res->len, e->frame, e->info.body_size);

  head = fragment_get_reassembled_id(&mot_reassembly_table, pinfo,
      mot_reasm_id(stream, packet_id, dg->dgtype, dg->tid));
  if (!(dg->last && dg->segnum == 0) && head != NULL && head->reassembled_in == pinfo->num)
    show_fragment_seq_tree(head, &mot_frag_items, obj_tree, pinfo, obj_tvb, &ti);

  if (e != NULL) {
    const char *title = res->hdr_from_dir ? "MOT Header (from directory)" : "MOT Header";
    tvbuff_t *hdr_tvb = tvb_new_child_real_data(obj_tvb, e->hdr, e->hdr_len, e->hdr_len);

    add_new_data_source(pinfo, hdr_tvb, title);
    ti = proto_tree_add_uint(obj_tree, res->hdr_from_dir ? hf_from_directory : hf_header_in,
        obj_tvb, 0, 0, e->frame);
    proto_item_set_generated(ti);
    dissect_mot_header(hdr_tvb, pinfo, obj_tree, 0, e->hdr_len, title);
    if (res->hdr_from_dir)
      mot_tap_queue(pinfo, dg, stream, packet_id, MOT_PART_HEADER, true,
          e->hdr, e->hdr_len, &e->info);
  }
  proto_tree_add_item(obj_tree, hf_body, obj_tvb, 0, res->len, ENC_NA);
  if (e != NULL && dg->dgtype == 4 && !e->info.compressed)
    dissect_body_image(obj_tvb, pinfo, obj_tree, e->info.mime);
  mot_tap_queue(pinfo, dg, stream, packet_id, MOT_PART_BODY, true,
      res->obj, res->len, e ? &e->info : NULL);

  col_append_fstr(pinfo->cinfo, COL_INFO, " [Reassembled MOT object tid %u, %s%s%u bytes]",
      dg->tid, name ? name : "", name ? ", " : "", res->len);
}

/* A complete MOT header, body or directory in this frame. */
static void
dissect_mot_object(tvbuff_t *obj_tvb, packet_info *pinfo, proto_tree *mot_tree,
    const mot_dg_t *dg, unsigned stream, unsigned packet_id, const mot_result_t *res)
{
  const mot_dir_entry_t *e = res->hdr;
  const char *name = NULL;

  switch (dg->dgtype) {
    case 3:
      name = dissect_mot_header(obj_tvb, pinfo, mot_tree, 0, res->len, "MOT Header");
      mot_tap_queue(pinfo, dg, stream, packet_id, MOT_PART_HEADER, true,
          res->obj, res->len, e ? &e->info : NULL);
      break;

    case 4:
    case 5:
      dissect_body_object(obj_tvb, pinfo, mot_tree, dg, stream, packet_id, res);
      return;

    case 6:
      dissect_directory(obj_tvb, pinfo, mot_tree, true);
      mot_tap_queue(pinfo, dg, stream, packet_id, MOT_PART_DIRECTORY, true,
          res->obj, res->len, NULL);
      if (res->dir != NULL && have_tap_listener(mot_eo_tap)) {
        mot_dir_tap_t t = { pinfo, stream, packet_id };
        wmem_map_foreach(res->dir, mot_dir_tap_entry, &t);
      }
      break;

    case 7:
      proto_tree_add_item(mot_tree, hf_compressed_dir, obj_tvb, 0, res->len, ENC_NA);
      mot_tap_queue(pinfo, dg, stream, packet_id, MOT_PART_DIRECTORY, true,
          res->obj, res->len, NULL);
      break;
  }

  if (name != NULL)
    col_append_fstr(pinfo->cinfo, COL_INFO, " [%u bytes, %s]", res->len, name);
  else
    col_append_fstr(pinfo->cinfo, COL_INFO, " [%u bytes]", res->len);
}

/* An object that is not complete: hand the listeners what is there from its
 * start up to the first missing segment. */
static void
tap_partial_object(const fragment_head *head, packet_info *pinfo, const mot_dg_t *dg,
    unsigned stream, unsigned packet_id, const mot_result_t *res)
{
  const fragment_item *f;
  unsigned next = 0, len = 0;
  uint8_t *data;

  if (head == NULL || dg->dgtype == 3 ||
      !(have_tap_listener(mot_follow_tap) || have_tap_listener(mot_eo_tap)))
    return;
  /* the list is sorted by segment number, with repeats */
  for (f = head->next; f != NULL && f->offset <= next; f = f->next) {
    if (f->offset == next && f->tvb_data != NULL) {
      len += f->len;
      next++;
    }
  }
  if (len == 0)
    return;
  data = (uint8_t *)wmem_alloc(pinfo->pool, len);
  next = len = 0;
  for (f = head->next; f != NULL && f->offset <= next; f = f->next) {
    if (f->offset == next && f->tvb_data != NULL) {
      tvb_memcpy(f->tvb_data, data + len, 0, f->len);
      len += f->len;
      next++;
    }
  }
  mot_tap_queue(pinfo, dg, stream, packet_id,
      dg->dgtype >= 6 ? MOT_PART_DIRECTORY : MOT_PART_BODY, false, data, len,
      res->hdr ? &res->hdr->info : NULL);
}

/* First pass: does this segment contradict the ones collected so far? Then
 * those are left over from another object with the same transport id. */
static bool
segment_conflicts(const fragment_head *head, tvbuff_t *seg_tvb, const mot_dg_t *dg)
{
  const fragment_item *f;

  if (head->flags & FD_DATALEN_SET) {
    /* datalen: number of the last segment */
    if (dg->segnum > head->datalen || dg->last != (dg->segnum == head->datalen))
      return true;
  }
  for (f = head->next; f != NULL; f = f->next) {
    if (dg->last && f->offset > dg->segnum)
      return true;
    if (f->offset == dg->segnum && f->tvb_data != NULL &&
        (f->len != dg->data_len || (f->len > 0 &&
          memcmp(tvb_get_ptr(f->tvb_data, 0, f->len), tvb_get_ptr(seg_tvb, 0, f->len), f->len) != 0)))
      return true;
  }
  return false;
}

/* First pass: how much of an object is there so far? */
static void
count_segments(const fragment_head *head, const mot_dg_t *dg, mot_result_t *res)
{
  const fragment_item *f, *prev = NULL;

  if (head == NULL)
    return;
  /* the list is sorted by segment number, with repeats */
  for (f = head->next; f != NULL; prev = f, f = f->next) {
    if (prev == NULL || f->offset != prev->offset)
      res->received++;
  }
  if (head->flags & FD_DATALEN_SET) {
    res->total = head->datalen + 1;   /* datalen: number of the last segment */
  } else if ((dg->dgtype == 4 || dg->dgtype == 5) && res->hdr != NULL && dg->data_len > 0) {
    /* All segments but the last have the same size, and this is not the last */
    unsigned total = (res->hdr->info.body_size + dg->data_len - 1) / dg->data_len;

    if (prev != NULL && total > prev->offset)   /* else the header is of another object */
      res->total = total;
  }
}

/* First pass: add the segment to its object. Segments of one object may
 * come in any order (a carousel can be picked up anywhere) and be repeated. */
static mot_result_t *
add_mot_segment(tvbuff_t *seg_tvb, packet_info *pinfo, const mot_dg_t *dg,
    unsigned stream, unsigned packet_id, uint32_t id)
{
  mot_conv_t *mc = get_mot_conv(pinfo);
  mot_result_t *res = wmem_new0(wmem_file_scope(), mot_result_t);
  fragment_head *head = fragment_get(&mot_reassembly_table, pinfo, id, NULL);
  mot_completed_t *done = (mot_completed_t *)wmem_map_lookup(mc->completed, GUINT_TO_POINTER(id));
  tvbuff_t *obj_tvb = NULL;
  bool single = dg->last && dg->segnum == 0;

  if (dg->dgtype == 4 || dg->dgtype == 5) {
    /* In directory mode the header is in the directory. Take it from the
     * last directory complete before this body, as a receiver would. */
    wmem_map_t *dir = mc->dir[stream][packet_id];

    if (dir != NULL)
      res->hdr = (const mot_dir_entry_t *)wmem_map_lookup(dir, GUINT_TO_POINTER(dg->tid));
    res->hdr_from_dir = res->hdr != NULL;
    if (res->hdr == NULL)
      res->hdr = (const mot_dir_entry_t *)wmem_map_lookup(mc->headers,
          GUINT_TO_POINTER(mot_reasm_id(stream, packet_id, 3, dg->tid)));
  }

  if (done != NULL) {
    /* Data groups are often sent several times in a row. Repeats of the one
     * that completed the object must not start it anew: that would leave a
     * stale segment behind for the next object with this transport id. */
    if (head == NULL && done->segnum == dg->segnum && done->len == dg->data_len &&
        tvb_memeql(seg_tvb, 0, done->data, done->len) == 0) {
      res->repeat_of = done->frame;
      return res;
    }
    wmem_map_remove(mc->completed, GUINT_TO_POINTER(id));
  }

  if (head != NULL && (single || segment_conflicts(head, seg_tvb, dg))) {
    tvbuff_t *old = fragment_delete(&mot_reassembly_table, pinfo, id, NULL);
    if (old != NULL)
      tvb_free(old);
  }

  if (single) {
    obj_tvb = seg_tvb;   /* nothing to reassemble */
  } else {
    head = fragment_add_seq_check(&mot_reassembly_table, seg_tvb, 0, pinfo,
        id, NULL, dg->segnum, dg->data_len, !dg->last);
    if (head != NULL && head->tvb_data != NULL)
      obj_tvb = head->tvb_data;
  }
  if (obj_tvb == NULL) {
    count_segments(fragment_get(&mot_reassembly_table, pinfo, id, NULL), dg, res);
    return res;
  }

  res->complete = true;
  res->len = tvb_captured_length(obj_tvb);
  res->obj = (const uint8_t *)tvb_memdup(wmem_file_scope(), obj_tvb, 0, res->len);
  if (!single) {
    done = wmem_new(wmem_file_scope(), mot_completed_t);
    done->segnum = dg->segnum;
    done->len = dg->data_len;
    done->data = (const uint8_t *)tvb_memdup(wmem_file_scope(), seg_tvb, 0, dg->data_len);
    done->frame = pinfo->num;
    wmem_map_insert(mc->completed, GUINT_TO_POINTER(id), done);
  }
  if (dg->dgtype == 3 && res->len >= 7) {
    mot_dir_entry_t *e = mot_keep_header(obj_tvb, pinfo, 0, res->len, dg->tid);
    wmem_map_insert(mc->headers, GUINT_TO_POINTER(id), e);
    res->hdr = e;
  } else if (dg->dgtype == 6) {
    res->dir = mot_directory_entries(obj_tvb, pinfo);
    if (res->dir != NULL)
      mc->dir[stream][packet_id] = res->dir;
  }
  return res;
}

/* Reassemble the object this segment belongs to, and dissect it in the
 * frame that completes it. */
static void
reassemble_mot_segment(tvbuff_t *seg_tvb, packet_info *pinfo, proto_tree *mot_tree,
    const mot_dg_t *dg, unsigned stream, unsigned packet_id)
{
  uint32_t id = mot_reasm_id(stream, packet_id, dg->dgtype, dg->tid);
  bool single = dg->last && dg->segnum == 0;
  unsigned n = GPOINTER_TO_UINT(p_get_proto_data(pinfo->pool, pinfo, proto_mot, MOT_KEY_DG_COUNT));
  const mot_result_t *res;
  fragment_head *head;
  proto_item *ti;

  /* A frame can hold several segments of one object, so the results are
   * kept by the position of the data group in the frame. */
  p_set_proto_data(pinfo->pool, pinfo, proto_mot, MOT_KEY_DG_COUNT, GUINT_TO_POINTER(n + 1));
  if (!PINFO_FD_VISITED(pinfo)) {
    res = add_mot_segment(seg_tvb, pinfo, dg, stream, packet_id, id);
    p_add_proto_data(wmem_file_scope(), pinfo, proto_mot, MOT_KEY_RESULT + n, (void *)res);
  } else {
    res = (const mot_result_t *)p_get_proto_data(wmem_file_scope(), pinfo, proto_mot, MOT_KEY_RESULT + n);
    if (res == NULL)
      return;
  }

  if (res->repeat_of != 0) {
    ti = proto_tree_add_uint(mot_tree, hf_repeat_of, seg_tvb, 0, 0, res->repeat_of);
    proto_item_set_generated(ti);
    return;
  }

  head = single ? NULL : fragment_get_reassembled_id(&mot_reassembly_table, pinfo, id);
  if (res->complete) {
    tvbuff_t *obj_tvb = seg_tvb;

    if (dg->dgtype == 4 || dg->dgtype == 5) {
      obj_tvb = tvb_new_child_real_data(seg_tvb, res->obj, res->len, res->len);
      add_new_data_source(pinfo, obj_tvb,
          wmem_strdup_printf(pinfo->pool, "Reassembled MOT object %u", dg->tid));
    } else if (!single) {
      obj_tvb = tvb_new_child_real_data(seg_tvb, res->obj, res->len, res->len);
      add_new_data_source(pinfo, obj_tvb, val_to_str_const(dg->dgtype, dg_type_vals, "MOT object"));
      if (head != NULL && head->reassembled_in == pinfo->num)
        show_fragment_seq_tree(head, &mot_frag_items, mot_tree, pinfo, obj_tvb, &ti);
    }
    dissect_mot_object(obj_tvb, pinfo, mot_tree, dg, stream, packet_id, res);
    return;
  }

  if (head != NULL) {
    ti = proto_tree_add_uint(mot_tree, hf_mot_reassembled_in, seg_tvb, 0, 0, head->reassembled_in);
    proto_item_set_generated(ti);
  } else {
    tap_partial_object(fragment_get(&mot_reassembly_table, pinfo, id, NULL),
        pinfo, dg, stream, packet_id, res);
  }
  if (res->received > 0) {
    const char *name = res->hdr ? res->hdr->info.name : NULL;

    ti = proto_tree_add_uint(mot_tree, hf_segs_received, seg_tvb, 0, 0, res->received);
    proto_item_set_generated(ti);
    if (res->total > 0) {
      ti = proto_tree_add_uint(mot_tree, hf_segs_total, seg_tvb, 0, 0, res->total);
      proto_item_set_generated(ti);
      col_append_fstr(pinfo->cinfo, COL_INFO, " [%s%s%u of %u segments]",
          name ? name : "", name ? ": " : "", res->received, res->total);
    } else {
      col_append_fstr(pinfo->cinfo, COL_INFO, " [%s%s%u segment%s so far]",
          name ? name : "", name ? ": " : "", res->received, plurality(res->received, "", "s"));
    }
  }
  if (dg->dgtype == 6 && dg->segnum == 0)
    dissect_directory(seg_tvb, pinfo, mot_tree, false);
}

static bool
dissect_mot(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data)
{
  mot_dg_t dg;
  proto_item *ti, *ci;
  proto_tree *mot_tree, *dg_tree;
  unsigned offset = 0;
  tvbuff_t *seg_tvb;

  if (!parse_data_group(tvb, pinfo, &dg))
    return false;

  col_set_str(pinfo->cinfo, COL_PROTOCOL, "MOT");
  col_append_sep_fstr(pinfo->cinfo, COL_INFO, " ", "%s tid %u seg %u%s",
      val_to_str_const(dg.dgtype, dg_type_vals, "?"), dg.tid, dg.segnum,
      dg.last ? " (last)" : "");

  ti = proto_tree_add_protocol_format(tree, proto_mot, tvb, 0, -1,
      "Multimedia Object Transfer (MOT), %s, transport id %u, segment %u",
      val_to_str_const(dg.dgtype, dg_type_vals, "?"), dg.tid, dg.segnum);
  mot_tree = proto_item_add_subtree(ti, ett_mot);
  proto_tree_add_item(mot_tree, hf_tid, tvb, dg.seg_hdr_offset - dg.uaf_len, 2, ENC_BIG_ENDIAN);

  /* for Follow MOT Stream on this frame */
  if (p_get_proto_data(wmem_file_scope(), pinfo, proto_mot, MOT_KEY_FIRST_TID) == NULL)
    p_add_proto_data(wmem_file_scope(), pinfo, proto_mot, MOT_KEY_FIRST_TID,
        GUINT_TO_POINTER(dg.tid + 1));

  dg_tree = proto_tree_add_subtree_format(mot_tree, tvb, 0, -1, ett_mot_dg, NULL,
      "Data Group type %u", dg.dgtype);
  proto_tree_add_item(dg_tree, hf_ext_flag, tvb, offset, 1, ENC_BIG_ENDIAN);
  proto_tree_add_item(dg_tree, hf_crc_flag, tvb, offset, 1, ENC_BIG_ENDIAN);
  proto_tree_add_item(dg_tree, hf_seg_flag, tvb, offset, 1, ENC_BIG_ENDIAN);
  proto_tree_add_item(dg_tree, hf_ua_flag, tvb, offset, 1, ENC_BIG_ENDIAN);
  proto_tree_add_item(dg_tree, hf_data_group_type, tvb, offset, 1, ENC_BIG_ENDIAN);
  offset++;
  proto_tree_add_item(dg_tree, hf_ci, tvb, offset, 1, ENC_BIG_ENDIAN);
  proto_tree_add_item(dg_tree, hf_ri, tvb, offset, 1, ENC_BIG_ENDIAN);
  offset++;
  if (dg.extflag) {
    proto_tree_add_item(dg_tree, hf_ext_field, tvb, offset, 2, ENC_BIG_ENDIAN);
    offset += 2;
  }

  {
    proto_tree *sess_tree = proto_tree_add_subtree(dg_tree, tvb, offset,
        dg.seg_hdr_offset - offset, ett_mot_session, NULL, "Session Header");
    proto_tree_add_item(sess_tree, hf_seglast, tvb, offset, 2, ENC_BIG_ENDIAN);
    proto_tree_add_item(sess_tree, hf_segnum, tvb, offset, 2, ENC_BIG_ENDIAN);
    offset += 2;
    proto_tree_add_item(sess_tree, hf_uafrfa, tvb, offset, 1, ENC_BIG_ENDIAN);
    proto_tree_add_item(sess_tree, hf_uaftid_flag, tvb, offset, 1, ENC_BIG_ENDIAN);
    proto_tree_add_item(sess_tree, hf_uafli, tvb, offset, 1, ENC_BIG_ENDIAN);
    offset++;
    proto_tree_add_item(sess_tree, hf_uaftid, tvb, offset, 2, ENC_BIG_ENDIAN);
    if (dg.uaf_len > 2)
      proto_tree_add_item(sess_tree, hf_uafadr, tvb, offset + 2, dg.uaf_len - 2, ENC_NA);
    offset += dg.uaf_len;
  }

  /* MOT segmentation header */
  proto_tree_add_item(dg_tree, hf_seg_rep, tvb, offset, 2, ENC_BIG_ENDIAN);
  ci = proto_tree_add_item(dg_tree, hf_seg_size, tvb, offset, 2, ENC_BIG_ENDIAN);
  if (dg.seg_size != dg.data_len)
    expert_add_info_format(pinfo, ci, &ei_mot_bad_length,
        "Segment size %u, but the segment carries %u bytes", dg.seg_size, dg.data_len);
  offset += 2;

  seg_tvb = tvb_new_subset_length(tvb, offset, dg.data_len);
  if (dg.data_len > 0)
    proto_tree_add_item(dg_tree, hf_dg_data, tvb, offset, dg.data_len, ENC_NA);
  offset += dg.data_len;
  if (dg.crcflag) {
    ci = proto_tree_add_item(dg_tree, hf_dg_crc, tvb, offset, 2, ENC_BIG_ENDIAN);
    proto_item_append_text(ci, " (Ok)");  /* the heuristic only accepts good CRCs */
    ci = proto_tree_add_boolean(dg_tree, hf_dg_crc_ok, tvb, offset, 2, true);
    proto_item_set_generated(ci);
  }

  {
    const drm_msc_ctx_t *ctx = (const drm_msc_ctx_t *)data;
    unsigned stream = 0, packet_id = 0;

    if (ctx != NULL) {
      if (ctx->stream >= 0 && ctx->stream <= 3)
        stream = (unsigned)ctx->stream;
      if (ctx->packet_id >= 0 && ctx->packet_id <= 3)
        packet_id = (unsigned)ctx->packet_id;
    }
    reassemble_mot_segment(seg_tvb, pinfo, mot_tree, &dg, stream, packet_id);
  }
  return true;
}
