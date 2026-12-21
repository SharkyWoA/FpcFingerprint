/* SPDX-License-Identifier: Apache-2.0 */
/*
 * WinShengFpcWakeIpc.h - Shared wake-on-touch IPC contract between
 * WinShengFpc.sys (FpcFingerprint) and ShengKeys.sys (QcomPower).
 *
 * WinShengFpc.sys detects a finger while the display is off (Modern Standby
 * S0ix) and notifies ShengKeys.sys through the permanent callback object
 * \Callback\ShengFpcWake. ShengKeys emits the same HID "System Wake Up"
 * report used for Hall lid-open, which turns the display on through the
 * Windows input stack (no undocumented power APIs required).
 *
 *   Argument1 = (PVOID)(ULONG_PTR)WINSHENG_FPC_WAKE_ARG_TOUCH -> touch wake
 *   Argument2 = unused (NULL)
 *
 * Both drivers open the object with ExCreateCallback(Create=TRUE,
 * AllowMultipleCallbacks=TRUE), so driver start order does not matter and
 * notifications are delivered even when the listener registered first.
 *
 * Keep this file byte-identical in both repositories.
 */
#ifndef WINSHENG_FPC_WAKE_IPC_H
#define WINSHENG_FPC_WAKE_IPC_H

#define WINSHENG_FPC_WAKE_CB_NAME   L"\\Callback\\ShengFpcWake"
#define WINSHENG_FPC_WAKE_ARG_TOUCH 1UL

#endif /* WINSHENG_FPC_WAKE_IPC_H */