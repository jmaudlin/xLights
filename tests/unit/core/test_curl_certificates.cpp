/***************************************************************
 * This source files comes from the xLights project
 * https://www.xlights.org
 * https://github.com/xLightsSequencer/xLights
 * See the github commit history for a record of contributing
 * developers.
 * Copyright claimed based on commit dates recorded in Github
 * License: https://github.com/xLightsSequencer/xLights/blob/master/License.txt
 **************************************************************/

#include <catch2/catch_test_macros.hpp>

#include "utils/CurlManager.h"
#include "utils/ip_utils.h"

#include <spdlog/sinks/null_sink.h>
#include <spdlog/spdlog.h>

#include <string>

TEST_CASE("HTTPS certificates are checked for hosts on the internet", "[curl]") {
    for (const char* url : {
             "https://api.github.com/repos/xLightsSequencer/xLights/releases",
             "https://github.com/a/b.exe",
             "https://api.openai.com/v1/models",
             "https://8.8.8.8/x",
             "https://172.15.0.1/x",
             "https://172.32.0.1/x",
             "https://192.169.0.1/x",
             "https://11.0.0.1/x",
             "https://[2001:4860:4860::8888]/x",
             // a local name that is not the host
             "https://192.168.1.10.example.com/x",
             "https://localhost.example.com/x",
             "https://192.168.1.10@example.com/x",
             "https://example.com/192.168.1.10",
             "https://example.com?h=falcon.local",
             "https://evil-local.com/x",
             "https://exa mple/x",
             "",
         }) {
        INFO(url);
        CHECK_FALSE(CurlManager::IsLocalNetworkUrl(url));
    }
}

TEST_CASE("Controllers on the local network may have self-signed certificates", "[curl]") {
    for (const char* url : {
             "https://192.168.1.10/api",
             "https://user:pw@192.168.1.10:8443/api",
             "https://10.1.2.3/",
             "https://172.16.0.1/",
             "https://172.31.255.254/",
             "https://169.254.4.5/",
             "https://127.0.0.1:11434/v1",
             "https://[::1]/",
             "https://[fe80::1]/",
             "https://[fd12:3456::1]/",
             "https://localhost:11434/",
             "https://FPP/api",
             "https://Falcon.LOCAL/",
             "https://falcon.local./",
             "https://wled.lan/",
             "https://pi.home.arpa/",
             "192.168.1.10/api",
         }) {
        INFO(url);
        CHECK(CurlManager::IsLocalNetworkUrl(url));
    }
}

TEST_CASE("A host that isn't an address or a name is not local", "[curl][ip_utils]") {
    CHECK_FALSE(ip_utils::IsLocalNetworkHost(""));
    CHECK_FALSE(ip_utils::IsLocalNetworkHost("."));
    CHECK_FALSE(ip_utils::IsLocalNetworkHost("::zz"));
    CHECK_FALSE(ip_utils::IsLocalNetworkHost("::ffff:8.8.8.8"));
}

// Hidden, as it needs the internet: run with "[.network]". It is the only test
// of the platform's own certificate store (Schannel on Windows).
TEST_CASE("Certificates are checked against the system's certificate store", "[.network]") {
    if (!spdlog::get("curl")) {
        spdlog::null_logger_mt("curl"); // the app registers it at startup
    }
    int rc = 0;
    std::string error;
    CurlManager::HTTPSPost("https://github.com/", "{}", "", "", "JSON", 30, {}, &rc, &error);
    INFO("github.com: " << rc << " " << error);
    CHECK(rc > 0);
    CHECK(error.empty());

    for (const char* url : { "https://self-signed.badssl.com/", "https://wrong.host.badssl.com/", "https://expired.badssl.com/" }) {
        rc = 0;
        error.clear();
        CurlManager::HTTPSPost(url, "{}", "", "", "JSON", 30, {}, &rc, &error);
        INFO(url << ": " << rc << " " << error);
        CHECK(rc == 0);
        // a site that can't be reached proves nothing
        CHECK((error.find("certificate") != std::string::npos || error.find("SEC_E_") != std::string::npos || error.find("CERT_E_") != std::string::npos));
    }
}
