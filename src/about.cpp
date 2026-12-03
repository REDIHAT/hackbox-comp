/*
    hackbox
    hackbox custom firmware
    Copyright (c) 2025 jbohack

    Licensed under the MIT License
    https://opensource.org/licenses/MIT

    SPDX-License-Identifier: MIT
*/

#include <Arduino.h>
#include "about.h"
#include "../include/sleep_manager.h"
#include "../include/screensaver.h"
#include "../include/display_mirror.h"
#include "snake.h"

extern U8G2_SSD1306_128X64_NONAME_F_HW_I2C u8g2;

#define KONAMI_LENGTH 10
static const uint8_t konamiSequence[KONAMI_LENGTH] = {
  BUTTON_PIN_UP,
  BUTTON_PIN_UP,
  BUTTON_PIN_DOWN,
  BUTTON_PIN_DOWN,
  BUTTON_PIN_LEFT,
  BUTTON_PIN_RIGHT,
  BUTTON_PIN_LEFT,
  BUTTON_PIN_RIGHT,
  BUTTON_PIN_LEFT,
  BUTTON_PIN_RIGHT
};

static uint8_t konamiIndex = 0;
static bool    snakeMode   = false;
static unsigned long lastKonamiKeyAt = 0;

static bool needsRedraw = true;

void aboutSetup() {
  pinMode(BUTTON_PIN_UP,    INPUT_PULLUP);
  pinMode(BUTTON_PIN_DOWN,  INPUT_PULLUP);
  pinMode(BUTTON_PIN_LEFT,  INPUT_PULLUP);
  pinMode(BUTTON_PIN_RIGHT, INPUT_PULLUP);

  snakeSetup();
  snakeMode = false;
  konamiIndex = 0;
  lastKonamiKeyAt = 0;
  needsRedraw = true;
}

void aboutLoop() {
  const uint8_t arrows[] = {
    BUTTON_PIN_UP,
    BUTTON_PIN_DOWN,
    BUTTON_PIN_LEFT,
    BUTTON_PIN_RIGHT
  };
  unsigned long now = millis();
  if (now - lastKonamiKeyAt >= 120) {
    for (auto pin : arrows) {
      if (digitalRead(pin) == LOW) {
        lastKonamiKeyAt = now;
        bool matchedKonami = (pin == konamiSequence[konamiIndex]);
        if (matchedKonami) {
          konamiIndex++;
          if (konamiIndex == KONAMI_LENGTH) {
            snakeMode   = true;
            konamiIndex = 0;
          }
          // Wait for release so that runApp()'s global LEFT=exit edge detector
          // doesn't tear the app down mid-Konami-sequence when the current step
          // is LEFT. Only consume the press on a successful match.
          waitButtonRelease(pin, 1000);
        } else {
          konamiIndex = (pin == konamiSequence[0]) ? 1 : 0;
        }
        break;
      }
    }
  }

  if (snakeMode) {
    snakeLoop();
    return;
  }

  if (!needsRedraw) {
    return;
  }

  needsRedraw = false;
  u8g2.clearBuffer();

  // Cyber corner HUD frame
  u8g2.drawLine(0, 0, 10, 0);    u8g2.drawLine(0, 0, 0, 10);
  u8g2.drawLine(117, 0, 127, 0); u8g2.drawLine(127, 0, 127, 10);
  u8g2.drawLine(0, 63, 10, 63);  u8g2.drawLine(0, 53, 0, 63);
  u8g2.drawLine(117, 63, 127, 63); u8g2.drawLine(127, 53, 127, 63);

  // Header badge
  u8g2.drawBox(16, 3, 96, 15);
  u8g2.setDrawColor(0);
  u8g2.setFont(u8g2_font_helvB08_tr);
  const char* title = "H A C K B O X";
  int16_t titleW = u8g2.getUTF8Width(title);
  u8g2.drawStr((128 - titleW) / 2, 14, title);
  u8g2.setDrawColor(1);

  // Day built (weekday only, no date) + Version
  u8g2.setFont(u8g2_font_5x8_tr);
  char buildLine[28];
  snprintf(buildLine, sizeof(buildLine), "BUILT: %s", getBuildWeekday());
  int16_t buildW = u8g2.getUTF8Width(buildLine);
  u8g2.drawStr((128 - buildW) / 2, 29, buildLine);

  char verLine[24];
  snprintf(verLine, sizeof(verLine), "BUILD %s", hackboxVersion);
  int16_t verW = u8g2.getUTF8Width(verLine);
  u8g2.drawStr((128 - verW) / 2, 40, verLine);

  u8g2.drawHLine(12, 43, 104);
  const char* motto = "> the hive is watching";
  int16_t mottoW = u8g2.getUTF8Width(motto);
  u8g2.drawStr((128 - mottoW) / 2, 53, motto);

  u8g2.setFont(u8g2_font_4x6_tr);
  u8g2.drawStr(6, 61, "<- BACK");

  u8g2.sendBuffer();
  displayMirrorSend(u8g2);
}

void aboutCleanup() {
  if (snakeMode) {
    snakeCleanup();
  }
}
