/*
 * SPDX-FileCopyrightText: 2026 Fakhri Adi Saputra
 * SPDX-License-Identifier: Apache-2.0
 */

#pragma once

#include <sys/types.h>

/**
 * Ad blocking for the whole phone: names on a list do not resolve. ZeroOne Hub writes the settings
 * and the compiled list to kDir, a thread here picks them up when they change.
 *
 * netd going down takes the network and the zygote with it, so everything that is missing, damaged
 * or unexpected means that the name is allowed.
 */
namespace android::net::dnsfilter {

/** Starts the thread that reads the settings and the list. */
void start();

/** Whether filtering is on at all. Cheap, for the way of every lookup. */
bool active();

/** Whether [uid] may look up [name]. [vpn]: the lookup goes through a VPN. */
bool allows(uid_t uid, const char* name, bool vpn);

}  // namespace android::net::dnsfilter
