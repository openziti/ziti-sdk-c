// Copyright (c) 2026.  NetFoundry Inc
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

//
//

#include "zl.h"

int zl_socket_af(ziti_socket_t s) {
#if _WIN32
    WSAPROTOCOL_INFO pi;
    int optlen = sizeof(pi);
    if (getsockopt(s, SOL_SOCKET, SO_PROTOCOL_INFO, (char *)&pi, &optlen) != 0) {
        return -1;
    }
    return pi.iAddressFamily;
#else
    struct sockaddr_storage addr = {0};
    socklen_t addrlen = sizeof(addr);
    if (getsockname(s, (struct sockaddr *) &addr, &addrlen) != 0) {
        return -1;
    }
    return addr.ss_family;
#endif
}
