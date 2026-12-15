// Copyright (c) 2022.  NetFoundry Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.


#ifndef ZITI_SDK_ZITILIB_H
#define ZITI_SDK_ZITILIB_H


#ifdef __cplusplus
extern "C" {
#endif

#include "externs.h"
#include "errors.h"
#include "enums.h"

#include <stdint.h>

typedef uint32_t ziti_handle_t;
#define ZITI_INVALID_HANDLE ((ziti_handle_t)-1)

/**
 * @brief Handle of an enrollment that waits for an interactive login, see [Ziti_enroll_with_idp].
 * Invalid is [ZITI_INVALID_HANDLE].
 */
typedef uint32_t ziti_enroll_handle_t;

#if _WIN32
#include <WinSock2.h>
typedef SOCKET ziti_socket_t;
#else
#include <netdb.h>
#include <netinet/in.h>

typedef int ziti_socket_t;
#endif

/**
 * @brief Initialize Ziti library.
 *
 * Creates a background processing thread for Ziti processing.
 *
 * A child forked from a process that initialized the library (e.g. the worker of a prefork server) does not run it:
 * fork() does not copy the processing thread. There, [Ziti_accept()] takes the clients of a socket that listened before
 * the fork, [Ziti_socket()] gives a plain socket, [Ziti_close()] closes the child's copy of a Ziti socket, and the other
 * calls fail ([ZITI_INVALID_STATE]) or leave the work to the system (names, connections to plain addresses).
 * A child forked after [Ziti_lib_shutdown()] can initialize the library of its own.
 */
ZITI_FUNC
void Ziti_lib_init(void);

/**
 * @brief return Ziti error code for last failed operation.
 * Use [ziti_errorstr] to get error message.
 * @return
 */
ZITI_FUNC
int Ziti_last_error(void);

/**
 * @brief enroll a new Ziti identity
 * @param jwt enrollment token
 * @param key private key (required for third party CA enrollment, otherwise optional)
 * @param cert identity x.509 certificate (required for third party CA enrollment, otherwise ignored)
 * @param id_json (output) identity in JSON format, caller is responsible for freeing it
 * @param id_json_len (output) length of id_json
 * @return ZITI_OK on success, error code on failures
 */
ZITI_FUNC
int Ziti_enroll_identity(const char *jwt, const char *key, const char *cert,
                         char **id_json, unsigned long *id_json_len);

/**
 * @brief Enroll a Ziti identity with an external identity provider (IdP).
 *
 * Bootstraps a Ziti identity from a controller and an ext-jwt-signer that the controller trusts.
 * Behavior depends on the enrollment mode:
 *
 * - ziti_enroll_none: returns the bootstrap config (CA + controller URL) immediately, \p idp is not used.
 * - ziti_enroll_token: the controller creates the identity (no CSR). The returned config has no cert/key:
 *   log in to it with [Ziti_load_context] and then [Ziti_login_with_token] or [Ziti_login_external].
 * - ziti_enroll_cert: a CSR is generated and the controller signs it for the IdP token.
 *   The returned config has the cert and key.
 *
 * \p controller is either of:
 * - the controller URL (e.g., "https://ctrl.example.com:1280"). The network JWT is fetched from the controller,
 *   which requires its TLS certificate to be verifiable by the OS trust store (publicly-trusted CA).
 * - the network JWT, obtained out of band. It is used to verify the controller, which allows privately-signed
 *   controllers.
 *
 * \p idp is either of:
 * - a token from the signer (a JWT, e.g., the OIDC token of a CI job). It is handed to the controller as is and
 *   the controller decides if it takes it: no signer is selected and no login is started.
 * - the name of an ext-jwt-signer, to log in with that signer.
 * - NULL, to log in with the first signer that offers the enrollment mode.
 *
 * Determination is made from the form of the string: a URL contains "://", a JWT has three dot separated
 * parts and starts with "eyJ".
 *
 * A login with a signer is interactive: the user opens a URL in a browser. The call does not wait for that:
 * it returns [ZITI_EXTERNAL_LOGIN_REQUIRED] and the handle of the pending enrollment in \p pending. Get the URL
 * to open with [Ziti_enroll_login_url], and the result with [Ziti_enroll_continue]. The login redirects to a fixed
 * local port, so only one enrollment can be pending: another one that needs a login fails with [ZITI_INVALID_STATE]
 * until the pending one is finished with [Ziti_enroll_continue] or [Ziti_enroll_cancel].
 * Without \p pending (NULL) an enrollment that needs a login fails with [ZITI_INVALID_STATE].
 *
 * This is a blocking call, apart from the wait for the login.
 *
 * @param controller controller URL or network JWT
 * @param mode enrollment mode (ziti_enroll_none, ziti_enroll_cert, ziti_enroll_token)
 * @param idp token or ext-jwt-signer name, or NULL
 * @param pending (output, optional) handle of the enrollment that waits for the login, set when the result is
 *                [ZITI_EXTERNAL_LOGIN_REQUIRED], [ZITI_INVALID_HANDLE] otherwise
 * @param id_json (output) identity in JSON format, caller is responsible for freeing it
 * @param id_json_len (output) length of id_json
 * @return ZITI_OK on success, [ZITI_EXTERNAL_LOGIN_REQUIRED] if the user has to log in (see above),
 *         error code on failure ([ZITI_INVALID_STATE] for missing arguments)
 */
ZITI_FUNC
int Ziti_enroll_with_idp(const char *controller, ziti_enroll_mode mode, const char *idp,
                         ziti_enroll_handle_t *pending,
                         char **id_json, unsigned long *id_json_len);

/**
 * @brief Get the URL that the user has to open to log in for a pending enrollment.
 *
 * The string belongs to the pending enrollment and must not be freed. It is valid until the enrollment is
 * resolved: [Ziti_enroll_continue] with any result other than [ZITI_TIMEOUT], or [Ziti_enroll_cancel].
 *
 * @param pending handle from [Ziti_enroll_with_idp]
 * @return the URL, or NULL if there is no such pending enrollment
 */
ZITI_FUNC
const char *Ziti_enroll_login_url(ziti_enroll_handle_t pending);

/**
 * @brief Wait for the login of a pending enrollment, and get its result.
 *
 * @param pending handle from [Ziti_enroll_with_idp]
 * @param timeout_ms how long to wait for the login, 0 waits for ever
 * @param id_json (output) identity in JSON format, caller is responsible for freeing it
 * @param id_json_len (output) length of id_json
 * @return ZITI_OK on success, [ZITI_TIMEOUT] if the login did not complete in time (the enrollment is still pending,
 *         call again), [ZITI_INVALID_STATE] if there is no such pending enrollment, or the error that ended the
 *         enrollment. The handle is released with any other result than [ZITI_TIMEOUT].
 */
ZITI_FUNC
int Ziti_enroll_continue(ziti_enroll_handle_t pending, int timeout_ms,
                         char **id_json, unsigned long *id_json_len);

/**
 * @brief Abandon a pending enrollment. The handle is released.
 *
 * @param pending handle from [Ziti_enroll_with_idp]
 * @return ZITI_OK, or [ZITI_INVALID_STATE] if there is no such pending enrollment
 */
ZITI_FUNC
int Ziti_enroll_cancel(ziti_enroll_handle_t pending);


/**
 * @brief Load Ziti identity.
 *
 * First it tries to parse [identity] as identity Json.
 * if that fails it tries to load it from file using [identity] as the path.
 *
 * Ziti identity handle is returned to [h] on success or if additional authentication is required
 * if passed [identity] parameter is deemed invalid the handle is set to [ZITI_INVALID_HANDLE] and error code is returned.
 *
 * @param h pointer to ziti_handle_t to be initialized
 * @param identity identity config JSON or path to a file.
 * @return
 *   [ZITI_OK] success, returned handle can be used to access/bind ziti services
 *   [ZITI_EXTERNAL_LOGIN_REQUIRED] if the identity requires external login,
 *               application must call [Ziti_get_ext_signers] to get available external signers
 *               and then call [Ziti_login_external] with the selected signer name.
 *   [ZITI_PARTIALLY_AUTHENTICATED] if the identity is partially authenticated and requires additional authentication (TOTP)
 *   [ZITI_MFA_NOT_ENROLLED] if the identity is not enrolled in MFA but is required for authentication
 *   [ZITI_INVALID_STATE] if [h] is NULL,
 *       or Ziti library has not been initialized with [Ziti_lib_init]
 *       or was shutdown with [Ziti_shutdown]
 *   [ZITI_INVALID_CONFIG] if [identity] is not a valid Ziti identity JSON
 */
ZITI_FUNC
int Ziti_load_context(ziti_handle_t *h, const char *identity);

/**
 * @brief Load Ziti identity with timeout control.
 *
 * Same as Ziti_load_context but with a timeout parameter to control
 * how long the context loading process should wait for API calls to complete.
 * This helps prevent indefinite retries when endpoints are not reachable.
 *
 * @param h pointer to ziti_handle_t to be initialized
 * @param identity identity config JSON or path to a file.
 * @param timeout_ms timeout in milliseconds for context loading operations.
 *                   If 0, uses default behavior (no timeout).
 *                   If > 0, context loading will fail with ZITI_TIMEOUT if not completed within this time.
 * @return
 *   [ZITI_OK] success, returned handle can be used to access/bind ziti services
 *   [ZITI_EXTERNAL_LOGIN_REQUIRED] if the identity requires external login,
 *               application must call [Ziti_get_ext_signers] to get available external signers
 *               and then call [Ziti_login_external] with the selected signer name.
 *   [ZITI_PARTIALLY_AUTHENTICATED] if the identity is partially authenticated and requires additional authentication (TOTP)
 *   [ZITI_MFA_NOT_ENROLLED] if the identity is not enrolled in MFA but is required for authentication
 *   [ZITI_TIMEOUT] if context loading did not complete within the specified timeout
 *   [ZITI_INVALID_STATE] if [h] is NULL,
 *        or Ziti library has not been initialized with [Ziti_lib_init]
 *        or was shutdown with [Ziti_shutdown]
 *   [ZITI_INVALID_CONFIG] if [identity] is not a valid Ziti identity JSON
 */
ZITI_FUNC
int Ziti_load_context_with_timeout(ziti_handle_t *h, const char *identity, int timeout_ms);


/**
 * @brief Get the names of external signers available for authentication.
 *
 * @return a dynamically allocated array of ziti_jwt_signer pointers, terminated with NULL.
 */
ZITI_FUNC
const char * const *  Ziti_get_ext_signers(ziti_handle_t ztx);

/**
 * @brief Start external login process.
 *
 * This method is used to start the external login process for the given Ziti context.
 * It will return a URL that the application should prompt user to open in their browser to complete the authentication.
 *
 * the returned URL must be freed with free().
 *
 * @param ztx Ziti context handle
 * @param signer_name name of the external JWT signer to use
 * @return URL to be opened in a browser, or NULL on error.
 */
ZITI_FUNC
char* Ziti_login_external(ziti_handle_t ztx, const char *signer_name);

/**
 * @brief Log in with an external token the application already holds.
 *
 * This is an alternative to [Ziti_login_external] for an application that has the token already (e.g. the OIDC
 * token of a CI job) and so has no signer to select and no browser to open. Call it for a context that
 * [Ziti_load_context] reported as [ZITI_EXTERNAL_LOGIN_REQUIRED], then [Ziti_wait_for_auth].
 *
 * The call returns when the token is submitted. An unusable token (cannot be parsed, expired) is reported here;
 * if the controller turns it down, [Ziti_wait_for_auth] fails.
 *
 * The token is copied: the application may discard its string as soon as the call returns.
 *
 * @param ztx Ziti context handle
 * @param token external JWT
 * @return ZITI_OK if the token was submitted, [ZITI_JWT_INVALID] if it cannot be used,
 *         [ZITI_INVALID_STATE] if the context is not waiting for a login or an argument is missing
 */
ZITI_FUNC
int Ziti_login_with_token(ziti_handle_t ztx, const char *token);

/**
 * @brief Login with TOTP code.
 *
 * This method is used to complete the authentication process by providing a TOTP code.
 * It should be called after the user has entered their TOTP code.
 *
 * @param ztx Ziti context handle
 * @param code TOTP code provided by the user
 * @return 0 on success, error code on failure
 */
ZITI_FUNC
int Ziti_login_totp(ziti_handle_t ztx, const char *code);

/**
 * @brief Wait for authentication to complete.
 *
 * This method blocks until the authentication is completed or the timeout is reached.
 * If the authentication is successful, it returns 0, otherwise it returns a negative error code.
 *
 * @param ztx Ziti context handle
 * @param timeout_ms timeout in milliseconds, 0 means no timeout
 * @return 0 on success, negative error code on failure
 */
ZITI_FUNC
int Ziti_wait_for_auth(ziti_handle_t ztx, int timeout_ms);

/**
 * @brief creates a socket handle(Windows) or file descriptor(*nix) suitable for connecting to a Ziti service
 * @param type socket type which defines communication semantics, only SOCK_STREAM and SOCK_DGRAM are supported at this time (see socket(2))
 * @return native socket handle
 */
ZITI_FUNC
ziti_socket_t Ziti_socket(int type);

/**
 * @brief close the given socket handle/file descriptor.
 * This method facilitates faster cleanup of Ziti socket. Calling standard close()/closesocket() methods still works but may lead to
 * race conditions.
 * @param socket
 */
ZITI_FUNC
int Ziti_close(ziti_socket_t socket);

/**
 * Check if the given socket handle/fd is attached to a Ziti connection via `Ziti_connect()`/`Ziti_bind()`
 * @param socket
 * @return 0 - not a ziti socket, 1 - connected ziti socket, 2 - ziti server socket
 */
ZITI_FUNC
int Ziti_check_socket(ziti_socket_t socket);

/**
 * @brief Connect socket to a Ziti service
 * @param socket socket handle created with [Ziti_socket()]
 * @param ztx Ziti context handle
 * @param service service name provided by [ztx]
 * @param terminator (optional) specific terminator to connect to
 * @return 0 on success, negative error code on failure
 */
ZITI_FUNC
int Ziti_connect(ziti_socket_t socket, ziti_handle_t ztx, const char *service, const char *terminator);

/**
 * @brief Connect socket to a Ziti service with the given intercept address
 * @param socket socket handle created with [Ziti_socket()]
 * @param host target hostname
 * @param port target port
 * @return
 */
ZITI_FUNC
int Ziti_connect_addr(ziti_socket_t socket, const char *host, unsigned int port);

/**
 * @brief Connect socket to a Ziti service with the given intercept sockaddr.
 * This method will fallback to standard connect, if address does not resolve to a Ziti service
 * @param socket socket handle
 * @param addr target address
 * @param addrlen length of the target address
 * @return
 */
ZITI_FUNC
int Ziti_connect_sockaddr(ziti_socket_t socket, const struct sockaddr *addr, int addrlen);

/**
 * @brief Bind socket to a Ziti service
 *
 * The socket is bound to a port of the loopback (127.0.0.1, or ::1 for an IPv6 socket): after [Ziti_listen()] it is a
 * real listening socket, where the library connects for every client of the service.
 * A socket the application bound before keeps its address. Bind it to the loopback, or not at all: on any other address
 * it listens for more than Ziti clients, which is logged as an error.
 *
 * @param socket socket handle created with [Ziti_socket()]
 * @param ztx Ziti context
 * @param service service name provided by [ztx]
 * @param terminator (optional) create specific terminator
 * @return 0 on success, negative error code on failure
 */
ZITI_FUNC
int Ziti_bind(ziti_socket_t socket, ziti_handle_t ztx, const char *service, const char *terminator);

/**
 * @brief marks the [socket] as a socket able to accept incoming connections
 *
 * The socket listens like any other: poll()/select() report a client as readable, and the accept() of the system takes
 * it as well as [Ziti_accept()] does. Clients that arrive before the socket listens are turned down, and so is a client
 * the backlog has no room for: at once where the system refuses the connection (macOS), after 5 seconds where it lets
 * the connection wait (Linux).
 *
 * @param socket a file descriptor created with [Ziti_socket()] and bound to a service with [Ziti_bind] or [Ziti_bind_addr]
 * @param backlog maximum size of the queue of pending connections.
 * @return On success, 0 is returned. On error -1, is returned and [Ziti_last_error()] is set to actual code.
 */
ZITI_FUNC
int Ziti_listen(ziti_socket_t socket, int backlog);

/**
 * @brief accept a client Ziti connection as a socket
 *
 * Accepts the next connection of the listening [socket], and gives the caller ID of its client. A connection that does
 * not come from Ziti (another program on the host can connect to the loopback port) is closed and skipped; the
 * accept() of the system would return it.
 *
 * If no pending connection requests are present, behavior depends on whether [socket] is marked non-blocking.
 * - marked as non-blocking: fails with error code EAGAIN or EWOULDBLOCK.
 * - not marked as non-blocking: blocks until a connection request is present.
 *
 * In a child forked after [Ziti_listen()], the parent goes on connecting the clients to the socket and this takes them
 * with the accept() of the system: [caller] is left empty, and connections that do not come from Ziti are not skipped.
 *
 * @param socket socket created with [Ziti_socket()], bound to a service with [Ziti_bind()] or [Ziti_bind_addr()], and is listening after [Ziti_listen()]
 * @param caller buffer to store caller ID (dialing identity name)
 * @param caller_len length of the [caller] buffer
 * @return on success returns a file descriptor for the accepted connection. on error -1 is returned, use [Ziti_last_error()] to get actual error code.
 */
ZITI_FUNC
ziti_socket_t Ziti_accept(ziti_socket_t socket, char *caller, int caller_len);


ZITI_FUNC
int Ziti_resolve(const char *host, const char *port, const struct addrinfo *hints, struct addrinfo **addrlist);

/**
 * @brief Shutdown Ziti library.
 *
 * All loaded contexts are shutdown and background thread is terminated.
 */
ZITI_FUNC
void Ziti_lib_shutdown(void);


#ifdef __cplusplus
}
#endif

#endif //ZITI_SDK_ZITILIB_H
