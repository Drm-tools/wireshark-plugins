#ifndef WIRESHARK_COMPAT_H
#define WIRESHARK_COMPAT_H

#include <epan/column-utils.h>
#include <epan/wmem_scopes.h>

extern int hf_drm_text;

#define check_col(cinfo, col) col_get_writable((cinfo), (col))
#define proto_tree_add_text(tree, tvb, start, length, ...) \
	proto_tree_add_none_format((tree), hf_drm_text, (tvb), (start), (length), __VA_ARGS__)
#define tvb_length(tvb) tvb_captured_length(tvb)
#define tvb_get_string(tvb, offset, length) \
	tvb_get_string_enc(wmem_packet_scope(), (tvb), (offset), (length), ENC_ASCII)
#define tvb_new_subset(tvb, offset, captured_length, reported_length) \
	tvb_new_subset_length_caplen((tvb), (offset), (captured_length), (reported_length))

#define DRM_DISSECTOR_ADAPTER(name) \
	static int name##_adapter(tvbuff_t *tvb, packet_info *pinfo, proto_tree *tree, void *data _U_) \
	{ \
		name(tvb, pinfo, tree); \
		return tvb_captured_length(tvb); \
	}

#endif
