#include "cxxgen1.h"
#include "typeinf.hpp"
#include "kernwin.hpp" // for msg()

// Thread-local capture target for parser diagnostics. parse_decls() reports
// errors/warnings through a printer_t function pointer, which is a plain C
// callback with no user-data argument, so we route the text through this
// thread-local buffer. idalib drives a database from a single worker thread, so
// thread-local keeps concurrent databases from clobbering each other's buffers.
static thread_local qstring *g_parse_capture = nullptr;

// printer_t-compatible callback. Appends the formatted diagnostic to the
// capture buffer (so it can be returned to the caller) and echoes it to the IDA
// message log so the errors remain visible on screen, matching the default
// behaviour you get when passing `msg` as the printer.
static AS_PRINTF(1, 2) int idalib_capture_printer(const char *format, ...) {
  va_list va;
  va_start(va, format);
  qstring line;
  line.cat_vsprnt(format, va);
  va_end(va);
  if (g_parse_capture != nullptr) {
    g_parse_capture->append(line);
  }
  return msg("%s", line.c_str());
}

// Parse `decls` into the local type library, capturing any diagnostics emitted
// by the parser into `errors`. Returns the number of errors (0 == success).
static int idalib_parse_capture(const char *decls, int flags, qstring &errors) {
  g_parse_capture = &errors;
  int nerr = parse_decls(nullptr, decls, idalib_capture_printer, flags);
  g_parse_capture = nullptr;
  return nerr;
}

static rust::String kind_from_tinfo(const tinfo_t &tif) {
  if (tif.is_struct()) {
    return rust::String("struct");
  }
  if (tif.is_union()) {
    return rust::String("union");
  }
  if (tif.is_enum()) {
    return rust::String("enum");
  }
  if (tif.is_func()) {
    return rust::String("function");
  }
  if (tif.is_ptr()) {
    return rust::String("pointer");
  }
  if (tif.is_array()) {
    return rust::String("array");
  }
  if (tif.is_typedef()) {
    return rust::String("typedef");
  }
  return rust::String("other");
}

bool idalib_get_local_type(uint32 ordinal, local_type_info &out) {
  tinfo_t tif;
  if (!tif.get_numbered_type(nullptr, ordinal, BTF_TYPEDEF, true)) {
    return false;
  }

  const char *name = get_numbered_type_name(nullptr, ordinal);
  if (name == nullptr || name[0] == '\0') {
    return false;
  }
  out.name = rust::String(name);

  const char *decl = tif.dstr();
  out.decl = decl ? rust::String(decl) : rust::String();
  out.kind = kind_from_tinfo(tif);
  return true;
}

bool idalib_declare_type(const char *decl, bool relaxed, bool replace, type_decl_result &out) {
  tinfo_t tif;
  qstring name;
  int pt_flags = PT_TYP | PT_SIL | PT_SEMICOLON;
  if (relaxed) {
    pt_flags |= PT_RELAXED;
  }
  if (!parse_decl(&tif, &name, nullptr, decl, pt_flags)) {
    out.code = TERR_BAD_TYPE;
    // parse_decl ran with PT_SIL and swallowed the diagnostics. Re-run through
    // parse_decls (which accepts a printer) purely to recover the human-readable
    // error text; on a parse failure nothing is added to the type library.
    qstring errbuf;
    int hti = HTI_HIGH;
    if (relaxed) {
      hti |= HTI_RELAXED;
    }
    idalib_parse_capture(decl, hti, errbuf);
    out.errors = errbuf.empty() ? rust::String("failed to parse declaration")
                                : rust::String(errbuf.c_str());
    return false;
  }

  if (name.empty()) {
    out.code = TERR_BAD_NAME;
    out.errors = rust::String("declaration does not define a named type");
    return false;
  }

  int ntf_flags = NTF_COPY;
  if (replace) {
    ntf_flags |= NTF_REPLACE;
  }
  tinfo_code_t code = tif.set_named_type(nullptr, name.c_str(), ntf_flags);
  out.code = code;
  out.name = rust::String(name.c_str());
  const char *decl_str = tif.dstr();
  out.decl = decl_str ? rust::String(decl_str) : rust::String();
  out.kind = kind_from_tinfo(tif);
  if (code != TERR_OK) {
    const char *es = tinfo_errstr(code);
    out.errors = es ? rust::String(es) : rust::String("failed to store named type");
  }
  return code == TERR_OK;
}

int idalib_declare_types(const char *decls, bool relaxed, type_decls_result &out) {
  int flags = HTI_HIGH;
  if (relaxed) {
    flags |= HTI_RELAXED;
  }
  qstring errbuf;
  int nerr = idalib_parse_capture(decls, flags, errbuf);
  out.count = nerr;
  out.errors = rust::String(errbuf.c_str());
  return nerr;
}

bool idalib_apply_decl_type(uint64_t ea, const char *decl, bool relaxed, bool delay, bool strict) {
  tinfo_t tif;
  qstring name;
  int pt_flags = PT_TYP | PT_SIL | PT_SEMICOLON;
  if (relaxed) {
    pt_flags |= PT_RELAXED;
  }
  if (!parse_decl(&tif, &name, nullptr, decl, pt_flags)) {
    return false;
  }

  uint32 flags = TINFO_DEFINITE;
  if (delay) {
    flags |= TINFO_DELAYFUNC;
  }
  if (strict) {
    flags |= TINFO_STRICT;
  }
  return apply_tinfo(static_cast<ea_t>(ea), tif, flags);
}

bool idalib_apply_named_type(uint64_t ea, const char *name) {
  return apply_named_type(static_cast<ea_t>(ea), name);
}

bool idalib_guess_tinfo(uint64_t id, type_guess_result &out) {
  tinfo_t tif;
  int code = guess_tinfo(&tif, static_cast<tid_t>(id));
  out.code = code;
  const char *decl = tif.dstr();
  out.decl = decl ? rust::String(decl) : rust::String();
  out.kind = kind_from_tinfo(tif);
  return true;
}
