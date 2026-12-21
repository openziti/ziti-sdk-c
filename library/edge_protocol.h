// Copyright (c) 2020-2026.  NetFoundry Inc
//
// 	Licensed under the Apache License, Version 2.0 (the "License");
// 	you may not use this file except in compliance with the License.
// 	You may obtain a copy of the License at
//
// 	https://www.apache.org/licenses/LICENSE-2.0
//
// 	Unless required by applicable law or agreed to in writing, software
// 	distributed under the License is distributed on an "AS IS" BASIS,
// 	WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// 	See the License for the specific language governing permissions and
// 	limitations under the License.


#ifndef ZITI_SDK_EDGE_PROTOCOL_H
#define ZITI_SDK_EDGE_PROTOCOL_H

#include <stdint.h>
#include "proto/edge_client.pb-c.h"

#ifdef __cplusplus
extern "C" {
#endif

enum content_type {

    ContentTypeHelloType = ZITI__EDGE_CLIENT__PB__CONTENT_TYPE__Hello,
    ContentTypePingType = ZITI__EDGE_CLIENT__PB__CONTENT_TYPE__Ping,
    ContentTypeResultType = ZITI__EDGE_CLIENT__PB__CONTENT_TYPE__Result,
    ContentTypeLatencyType = ZITI__EDGE_CLIENT__PB__CONTENT_TYPE__Latency,

    ContentTypeConnect = ZITI__EDGE_CLIENT__PB__CONTENT_TYPE__ConnectType,
    ContentTypeStateConnected = ZITI__EDGE_CLIENT__PB__CONTENT_TYPE__StateConnectedType,
    ContentTypeStateClosed = ZITI__EDGE_CLIENT__PB__CONTENT_TYPE__StateClosedType,
    ContentTypeData = ZITI__EDGE_CLIENT__PB__CONTENT_TYPE__DataType,
    ContentTypeDial = ZITI__EDGE_CLIENT__PB__CONTENT_TYPE__DialType,
    ContentTypeDialSuccess = ZITI__EDGE_CLIENT__PB__CONTENT_TYPE__DialSuccessType,
    ContentTypeDialFailed = ZITI__EDGE_CLIENT__PB__CONTENT_TYPE__DialFailedType,
    ContentTypeBind = ZITI__EDGE_CLIENT__PB__CONTENT_TYPE__BindType,
    ContentTypeUnbind = ZITI__EDGE_CLIENT__PB__CONTENT_TYPE__UnbindType,
    ContentTypeUpdateBind = ZITI__EDGE_CLIENT__PB__CONTENT_TYPE__UpdateBindType,
    ContentTypeHealthEvent = ZITI__EDGE_CLIENT__PB__CONTENT_TYPE__HealthEventType,

    ContentTypeUpdateToken = ZITI__EDGE_CLIENT__PB__CONTENT_TYPE__UpdateTokenType,
    ContentTypeUpdateTokenSuccess = ZITI__EDGE_CLIENT__PB__CONTENT_TYPE__UpdateTokenSuccessType,
    ContentTypeUpdateTokenFailure = ZITI__EDGE_CLIENT__PB__CONTENT_TYPE__UpdateTokenFailureType,

    ContentTypeConnInspectRequest = ZITI__EDGE_CLIENT__PB__CONTENT_TYPE__ConnInspectRequest,
    ContentTypeConnInspectResponse = ZITI__EDGE_CLIENT__PB__CONTENT_TYPE__ConnInspectResponse,
    ContentTypeBindSuccess = ZITI__EDGE_CLIENT__PB__CONTENT_TYPE__BindSuccess,

    ContentTypePostureResponse = ZITI__EDGE_CLIENT__PB__CONTENT_TYPE__PostureResponseType,
    ContentTypeServicePostureRequest = ZITI__EDGE_CLIENT__PB__CONTENT_TYPE__ServicePostureStateRequestType,
    ContentTypeServicePostureResponse = ZITI__EDGE_CLIENT__PB__CONTENT_TYPE__ServicePostureStateResponseType,
};

extern const char* content_type_id(enum content_type ct);

enum header_id {

    // channel headers: github.com/openziti/channel/v5/message.go
    ConnectionIdHeader = 0,
    ReplyForHeader = 1,
    ResultSuccessHeader = 2,
    HelloRouterAdvertisementsHeader = 3,
    HelloVersionHeader = 4,
    HeartbeatHeader = 5,
    HeartbeatResponseHeader = 6,
    TypeHeader = 7,
    IdHeader = 8,
    IsGroupedHeader = 9,
    GroupSecretHeader = 10,
    IsFirstGroupConnection = 11,
    UnderlayTypeHeader = 12,

    LatencyProbeTime = 128,
    UUIDHeader = ZITI__EDGE_CLIENT__PB__HEADER_ID__UUID,

    ConnIdHeader = ZITI__EDGE_CLIENT__PB__HEADER_ID__ConnId,
    SeqHeader = ZITI__EDGE_CLIENT__PB__HEADER_ID__Seq,
    SessionTokenHeader = ZITI__EDGE_CLIENT__PB__HEADER_ID__SessionToken,
    PublicKeyHeader = ZITI__EDGE_CLIENT__PB__HEADER_ID__PublicKey,
    CostHeader = ZITI__EDGE_CLIENT__PB__HEADER_ID__Cost,
    PrecedenceHeader = ZITI__EDGE_CLIENT__PB__HEADER_ID__Precedence,
    TerminatorIdentityHeader = ZITI__EDGE_CLIENT__PB__HEADER_ID__TerminatorIdentity,
    TerminatorIdentitySecretHeader = ZITI__EDGE_CLIENT__PB__HEADER_ID__TerminatorIdentitySecret,
    CallerIdHeader = ZITI__EDGE_CLIENT__PB__HEADER_ID__CallerId,
    CryptoMethodHeader = ZITI__EDGE_CLIENT__PB__HEADER_ID__CryptoMethod,
    FlagsHeader = ZITI__EDGE_CLIENT__PB__HEADER_ID__Flags,
    AppDataHeader = ZITI__EDGE_CLIENT__PB__HEADER_ID__AppData,
    RouterProvidedConnId = ZITI__EDGE_CLIENT__PB__HEADER_ID__RouterProvidedConnId,
    ErrorCodeHeader = ZITI__EDGE_CLIENT__PB__HEADER_ID__ErrorCode,
    ListenerId = ZITI__EDGE_CLIENT__PB__HEADER_ID__ListenerId,
    CircuitIdHeader = ZITI__EDGE_CLIENT__PB__HEADER_ID__CircuitId,
    ConnTypeHeader = ZITI__EDGE_CLIENT__PB__HEADER_ID__ConnType,
    SupportsInspectHeader = ZITI__EDGE_CLIENT__PB__HEADER_ID__SupportsInspect,
    SupportsBindSuccessHeader = ZITI__EDGE_CLIENT__PB__HEADER_ID__SupportsBindSuccess,
    ConnectionMarkerHeader = ZITI__EDGE_CLIENT__PB__HEADER_ID__ConnectionMarker,
    StickyTokenHeader = ZITI__EDGE_CLIENT__PB__HEADER_ID__StickinessToken,
    SupportsPostureChecksHeader = ZITI__EDGE_CLIENT__PB__HEADER_ID__SupportsPostureChecks,
    StructuredErrorHeader = ZITI__EDGE_CLIENT__PB__HEADER_ID__StructuredError,
    DialerIdentityIdHeader = ZITI__EDGE_CLIENT__PB__HEADER_ID__DialerIdentityId,
    DialerIdentityNameHeader = ZITI__EDGE_CLIENT__PB__HEADER_ID__DialerIdentityName,
    ServiceIdHeader = ZITI__EDGE_CLIENT__PB__HEADER_ID__ServiceId,
    ServiceIdentifierTypeHeader = ZITI__EDGE_CLIENT__PB__HEADER_ID__ServiceIdentifierType,
    ConnectRequestIdHeader = ZITI__EDGE_CLIENT__PB__HEADER_ID__ConnectRequestId,
    RouterCapabilitiesHeader = ZITI__EDGE_CLIENT__PB__HEADER_ID__RouterCapabilities,
    HealthStatusHeader = ZITI__EDGE_CLIENT__PB__HEADER_ID__HealthStatus,
    // underlay addresses of a relayed connection: initiator pair on Connect, terminator pair on dial success
    TerminatorLocalAddressHeader = ZITI__EDGE_CLIENT__PB__HEADER_ID__TerminatorLocalAddress,
    TerminatorRemoteAddressHeader = ZITI__EDGE_CLIENT__PB__HEADER_ID__TerminatorRemoteAddress,
    InitiatorLocalAddressHeader = ZITI__EDGE_CLIENT__PB__HEADER_ID__InitiatorLocalAddress,
    InitiatorRemoteAddressHeader = ZITI__EDGE_CLIENT__PB__HEADER_ID__InitiatorRemoteAddress,
};

typedef uint8_t connection_type_t;
enum connection_type {
    ConnTypeInvalid,
    ConnTypeDial = 1,
    ConnTypeBind = 2,
    ConnTypeUnknown = 3,
};

enum crypto_method {
    CryptoMethodLibsodium = 0,
};

enum edge_flag {
    // half close connection no more data messages are expected
    // after receipt of message with this flag
    EDGE_FIN = ZITI__EDGE_CLIENT__PB__FLAG__FIN,
    // indicates that peer will send data messages with specially constructed UUID headers
    EDGE_TRACE_UUID = ZITI__EDGE_CLIENT__PB__FLAG__TRACE_UUID,
    // indicates that peer can accept multipart data messages
    EDGE_MULTIPART = ZITI__EDGE_CLIENT__PB__FLAG__MULTIPART,
    // indicates connection with stream semantics
    // this allows consolidation of payloads to lower overhead
    EDGE_STREAM = ZITI__EDGE_CLIENT__PB__FLAG__STREAM,
    // set on data message with multiple payloads
    EDGE_MULTIPART_MSG = ZITI__EDGE_CLIENT__PB__FLAG__MULTIPART_MSG,
};

// bit masks for the RouterCapabilitiesHeader value; the proto KIND values are bit positions
enum router_capability {
    ROUTER_CAPABILITY_MultiChannel = 1 << ZITI__EDGE_CLIENT__PB__ROUTER_CAPABILITY__KIND__MultiChannel,
    ROUTER_CAPABILITY_CONNECT_V2 = 1 << ZITI__EDGE_CLIENT__PB__ROUTER_CAPABILITY__KIND__ConnectV2,
    ROUTER_CAPABILITY_ServiceSubscriptions = 1 << ZITI__EDGE_CLIENT__PB__ROUTER_CAPABILITY__KIND__ServiceSubscriptions,
    ROUTER_CAPABILITY_PostureChecks = 1 << ZITI__EDGE_CLIENT__PB__ROUTER_CAPABILITY__KIND__PostureChecks,
    ROUTER_CAPABILITY_BindSuccess = 1 << ZITI__EDGE_CLIENT__PB__ROUTER_CAPABILITY__KIND__BindSuccess,
};

#ifdef __cplusplus
}
#endif

#endif //ZITI_SDK_EDGE_PROTOCOL_H
