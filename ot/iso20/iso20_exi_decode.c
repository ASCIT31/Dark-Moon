/* SPDX-License-Identifier: Apache-2.0
 * ot-offline helper: decode an ISO 15118-20 CommonMessages EXI stream (V2GTP payload or bare EXI) with the vendored
 * EVerest/libcbv2g codec and print, as JSON, which -20 message it is. Offline only: reads a local file, no network,
 * no dynamic input beyond the bytes. Used by `ot-offline iso20-exi`. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <cbv2g/common/exi_bitstream.h>
#include <cbv2g/iso_20/iso20_CommonMessages_Datatypes.h>
#include <cbv2g/iso_20/iso20_CommonMessages_Decoder.h>

#define MSGS(X) \
  X(SessionSetupReq) X(SessionSetupRes) X(AuthorizationSetupReq) X(AuthorizationSetupRes) \
  X(AuthorizationReq) X(AuthorizationRes) X(ServiceDiscoveryReq) X(ServiceDiscoveryRes) \
  X(ServiceDetailReq) X(ServiceDetailRes) X(ServiceSelectionReq) X(ServiceSelectionRes) \
  X(ScheduleExchangeReq) X(ScheduleExchangeRes) X(PowerDeliveryReq) X(PowerDeliveryRes) \
  X(MeteringConfirmationReq) X(MeteringConfirmationRes) X(SessionStopReq) X(SessionStopRes) \
  X(CertificateInstallationReq) X(CertificateInstallationRes) \
  X(VehicleCheckInReq) X(VehicleCheckInRes) X(VehicleCheckOutReq) X(VehicleCheckOutRes)

int main(int argc, char** argv) {
    if (argc != 2) { fprintf(stderr, "usage: iso20-exi-decode <file>\n"); return 2; }
    FILE* fp = fopen(argv[1], "rb");
    if (!fp) { printf("{\"ok\":false,\"error\":\"open\"}\n"); return 2; }
    static uint8_t buf[65536];
    size_t n = fread(buf, 1, sizeof(buf), fp); fclose(fp);
    if (n == 0) { printf("{\"ok\":false,\"error\":\"empty\"}\n"); return 2; }
    uint8_t* exi = buf; size_t exilen = n;
    /* skip a V2GTP header (01 fe 80 01 + 4-byte length) if present */
    if (n >= 8 && buf[0] == 0x01 && buf[1] == 0xfe) { exi = buf + 8; exilen = n - 8; }

    struct iso20_exiDocument doc;
    init_iso20_exiDocument(&doc);
    exi_bitstream_t s;
    exi_bitstream_init(&s, exi, exilen, 0, NULL);
    int rc = decode_iso20_exiDocument(&s, &doc);
    if (rc != 0) { printf("{\"ok\":false,\"decode_rc\":%d}\n", rc); return 3; }

    const char* msg = "unknown";
    #define PICK(name) if (doc.name##_isUsed) msg = #name;
    MSGS(PICK)
    #undef PICK
    printf("{\"ok\":true,\"codec\":\"libcbv2g (vendored, Apache-2.0)\","
           "\"schema\":\"urn:iso:std:iso:15118:-20:CommonMessages\",\"protocol\":\"ISO 15118-20\","
           "\"decode_rc\":0,\"message\":\"%s\",\"v2gtp_header\":%s,\"exi_bytes\":%zu}\n",
           msg, (exi != buf) ? "true" : "false", exilen);
    return 0;
}
