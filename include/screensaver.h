/*
    hackbox
    hackbox custom firmware - Screensaver & Build Utility System

    Licensed under the MIT License
    https://opensource.org/licenses/MIT

    SPDX-License-Identifier: MIT
*/

#ifndef SCREENSAVER_H
#define SCREENSAVER_H

#include <stdint.h>

enum ScreensaverMode : uint8_t {
  SS_MODE_CYCLE       = 0,  // Default: cycles through all screensavers
  SS_MODE_DASAI_MOCHI = 1,  // Animated Dasai Mochi cyber companion face
  SS_MODE_MATRIX      = 2,  // Falling Matrix digital rain
  SS_MODE_WARP        = 3,  // 3D Starfield cyber warp
  SS_MODE_RADAR       = 4,  // RF pulse sweep radar
  SS_MODE_BOUNCE      = 5,  // Bouncing HACKBOX cyber badge
  SS_MODE_BLANK       = 6   // Blank display off (classic OLED sleep)
};

#define SS_MODE_COUNT             7
#define EEPROM_ADDRESS_SS_MODE    21
#define EEPROM_ADDRESS_SS_TIMEOUT 22
#define EEPROM_ADDRESS_SS_MAGIC   23
#define SS_EEPROM_MAGIC_VALUE     0x53

extern const unsigned long screensaverTimeouts[];
extern const char* screensaverTimeoutNames[];
extern const int screensaverTimeoutCount;
extern const char* screensaverModeNames[];

extern uint8_t screensaverMode;
extern uint8_t screensaverTimeoutIndex;

void screensaverSetup();
bool screensaverIsEnabled();
unsigned long screensaverGetDelayMs();

void screensaverSetMode(uint8_t mode);
void screensaverCycleMode();
void screensaverSetTimeoutIndex(uint8_t idx);
void screensaverCycleTimeout();

void screensaverStart();
void screensaverStop(bool restoreBuffer = true, bool flushDisplay = true);
bool screensaverIsActive();
void screensaverLoop();

// Compute build weekday from __DATE__ ("MONDAY".."SUNDAY"), no calendar date.
const char* getBuildWeekday();

// Boot sequence animations (2 seconds each, skippable cleanly on button press)
void playStartupHackerAnimation(const unsigned char* logoXbm);
void showStartupInfoScreen();

#endif
