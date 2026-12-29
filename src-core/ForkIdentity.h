#pragma once

// What sets this fork apart from the official xLights build. Kept out of
// xLightsVersion.h, which upstream changes with every release.

// Shown after "xLights" in the window title.
inline constexpr const char* FORK_LABEL = " (Fork)";

// GitHub repository whose releases the update check offers.
inline constexpr const char* FORK_REPOSITORY = "jmaudlin/xLights";

// Crash reports go to the upstream developer's server, who can't act on ours.
// They are still saved on this computer.
inline constexpr bool FORK_UPLOADS_CRASH_REPORTS = false;
