#pragma once

#include <optional>

#include <sys/types.h>

#include "platform/session_state.hpp"
#include "platform/single_instance.hpp"

// The session file proves a connected console client only while the lock is
// held by the pid it names: a killed client leaves the file behind.
inline std::optional<SessionState> LiveSession(const std::optional<SessionState> &state,
                                               const LockHolder &holder)
{
    if (holder.state != LockState::Held || holder.pid == 0 || !state || state->pid != holder.pid)
    {
        return std::nullopt;
    }

    return state;
}

// --disconnect signals only a connected console client, which runs as root.
// The GUI holds the same lock as the user, and a console client still logging
// in has no file yet; neither is touched.
inline std::optional<pid_t> DisconnectTarget(const std::optional<SessionState> &state,
                                             const LockHolder &holder)
{
    const std::optional<SessionState> live = LiveSession(state, holder);
    if (!live || holder.uid != 0)
    {
        return std::nullopt;
    }

    return live->pid;
}
