package com.automatethethings.truststrap.config

/**
 * The settings of [BootstrapMethod.DIRECT], which fetches the CA bundle over HTTPS. The system trust
 * store and the host name in the URL decide whether the server is trusted.
 *
 * @property serverUrl the base URL of the bootstrap server, such as `https://ca.example.com:8443`. Use an
 * `https` URL. The client removes slashes at the end and adds the path `/v1/ca/bootstrap`. If the URL
 * has no port, the client uses the default port of its scheme. If the URL is blank, which is the
 * default, the method fails with
 * [com.automatethethings.truststrap.error.DirectException].
 */
data class DirectConfig(
    val serverUrl: String = ""
)
