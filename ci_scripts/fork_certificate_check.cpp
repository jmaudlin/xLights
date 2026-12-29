// Checks CurlManager's HTTPS certificate handling against real sites, using the
// platform's own certificate store. Built by .github/workflows/Fork_Certificates.yml.
#include "utils/CurlManager.h"
#include "utils/AppCallbacks.h"
#include "utils/TraceLog.h"
#include "utils/xlExceptionDescribe.h"

#include <spdlog/sinks/null_sink.h>
#include <spdlog/spdlog.h>

#include <chrono>
#include <cstdio>
#include <string>
#include <thread>

// JobPool, which ip_utils needs, calls these. Nothing here starts a job.
void AppCallbacks::HandleUnhandledException() {}
void AppCallbacks::SetupThreadCrashHandler() {}
void TraceLog::ClearTraceMessages() {}
std::string DescribeCurrentException() { return {}; }

static int failures = 0;

static void Check(const char* url, bool wantTrusted)
{
    int rc = 0;
    std::string error;
    // The test sites are often slow to answer, and a timeout proves nothing.
    for (int attempt = 0; attempt < 12; ++attempt) {
        rc = 0;
        error.clear();
        CurlManager::HTTPSPost(url, "{}", "", "", "JSON", 30, {}, &rc, &error);
        if (error.find("timed out") == std::string::npos) {
            break;
        }
        std::this_thread::sleep_for(std::chrono::seconds(3));
    }
    const bool certificateError = error.find("certificate") != std::string::npos || error.find("SEC_E_") != std::string::npos || error.find("CERT_E_") != std::string::npos;
    const bool downloaded = CurlManager::HTTPSGetFile(url, "fork_certificate_check.tmp", "", "", 30);
    const bool ok = wantTrusted ? (rc > 0 && error.empty() && downloaded) : (rc == 0 && certificateError && !downloaded);
    printf("%s %s: response %d, downloaded %d, error: %s\n", ok ? "ok  " : "FAIL", url, rc, downloaded, error.c_str());
    if (!ok) {
        ++failures;
    }
}

int main()
{
    spdlog::null_logger_mt("curl");
    Check("https://github.com/", true);
    Check("https://badssl.com/", true);
    Check("https://self-signed.badssl.com/", false);
    Check("https://wrong.host.badssl.com/", false);
    Check("https://expired.badssl.com/", false);
    Check("https://untrusted-root.badssl.com/", false);
    return failures == 0 ? 0 : 1;
}
