/*
    hackbox
    hackbox custom firmware - Screensaver & Build Utility System

    Features:
      - Cycle mode (default): rotates smoothly through all animations
      - Dasai Mochi: expressive animated OLED cyber companion face
      - Matrix Rain: cascading multi-speed digital rain glyphs
      - Cyber Warp: 3D starfield warp speed effect
      - Pulse Radar: rotating RF sweep radar with live telemetry
      - HackBox Bounce: sleek bouncing cyber badge with flash impact

    Licensed under the MIT License
    https://opensource.org/licenses/MIT

    SPDX-License-Identifier: MIT
*/

#include <Arduino.h>
#include <EEPROM.h>
#include <U8g2lib.h>
#include <math.h>
#include <string.h>
#include <stdlib.h>

#include "../include/screensaver.h"
#include "../include/about.h"
#include "../include/display_mirror.h"
#include "../include/sleep_manager.h"

extern U8G2_SSD1306_128X64_NONAME_F_HW_I2C u8g2;

const unsigned long screensaverTimeouts[] = {15, 30, 60, 120, 300, 0};
const char* screensaverTimeoutNames[] = {"15s", "30s", "1m", "2m", "5m", "Off"};
const int screensaverTimeoutCount = 6;

const char* screensaverModeNames[SS_MODE_COUNT] = {
  "Cycle",
  "Mochi",
  "Matrix",
  "Warp",
  "Radar",
  "Bounce",
  "Off"
};

uint8_t screensaverMode = SS_MODE_CYCLE;
uint8_t screensaverTimeoutIndex = 1; // Default 30s

static bool s_active = false;
static bool s_bufferSaved = false;
static uint8_t s_savedBuffer[1024];

static unsigned long s_startedAt = 0;
static unsigned long s_lastFrameAt = 0;
static unsigned long s_lastCycleSwitchAt = 0;
static uint8_t s_cycleSubMode = SS_MODE_DASAI_MOCHI;
static bool s_initedMatrix = false;
static bool s_initedWarp = false;
static bool s_initedRadar = false;
static bool s_initedBounce = false;

static const unsigned long SS_CYCLE_INTERVAL_MS = 10000;
static const unsigned long SS_FRAME_INTERVAL_MS = 45; // ~22 FPS

const char* getBuildWeekday() {
  static const char* const days[] = {
    "SUNDAY", "MONDAY", "TUESDAY", "WEDNESDAY", "THURSDAY", "FRIDAY", "SATURDAY"
  };
  static const char* const months = "JanFebMarAprMayJunJulAugSepOctNovDec";
  char monStr[4] = { __DATE__[0], __DATE__[1], __DATE__[2], '\0' };
  const char* found = strstr(months, monStr);
  int m = found ? ((int)(found - months) / 3 + 1) : 1;
  int d = atoi(__DATE__ + 4);
  int y = atoi(__DATE__ + 7);
  static const int t[] = { 0, 3, 2, 5, 0, 3, 5, 1, 4, 6, 2, 4 };
  if (m < 3) y -= 1;
  int w = (y + y / 4 - y / 100 + y / 400 + t[m - 1] + d) % 7;
  if (w < 0 || w > 6) w = 0;
  return days[w];
}

void screensaverSetup() {
  uint8_t magic = EEPROM.read(EEPROM_ADDRESS_SS_MAGIC);
  uint8_t mode  = EEPROM.read(EEPROM_ADDRESS_SS_MODE);
  uint8_t tidx  = EEPROM.read(EEPROM_ADDRESS_SS_TIMEOUT);

  if (magic != SS_EEPROM_MAGIC_VALUE ||
      mode >= SS_MODE_COUNT ||
      tidx >= (uint8_t)screensaverTimeoutCount) {
    screensaverMode = SS_MODE_CYCLE;
    screensaverTimeoutIndex = 1; // 30s
    EEPROM.write(EEPROM_ADDRESS_SS_MODE, screensaverMode);
    EEPROM.write(EEPROM_ADDRESS_SS_TIMEOUT, screensaverTimeoutIndex);
    EEPROM.write(EEPROM_ADDRESS_SS_MAGIC, SS_EEPROM_MAGIC_VALUE);
    EEPROM.commit();
  } else {
    screensaverMode = mode;
    screensaverTimeoutIndex = tidx;
  }
}

bool screensaverIsEnabled() {
  return screensaverMode != SS_MODE_OFF && screensaverGetDelayMs() > 0;
}

unsigned long screensaverGetDelayMs() {
  if (screensaverTimeoutIndex >= (uint8_t)screensaverTimeoutCount) {
    return 30000UL;
  }
  return screensaverTimeouts[screensaverTimeoutIndex] * 1000UL;
}

void screensaverSetMode(uint8_t mode) {
  if (mode >= SS_MODE_COUNT) mode = SS_MODE_CYCLE;
  screensaverMode = mode;
  EEPROM.write(EEPROM_ADDRESS_SS_MODE, screensaverMode);
  EEPROM.write(EEPROM_ADDRESS_SS_MAGIC, SS_EEPROM_MAGIC_VALUE);
  EEPROM.commit();
}

void screensaverCycleMode() {
  screensaverSetMode((screensaverMode + 1) % SS_MODE_COUNT);
}

void screensaverSetTimeoutIndex(uint8_t idx) {
  if (idx >= (uint8_t)screensaverTimeoutCount) idx = 1;
  screensaverTimeoutIndex = idx;
  EEPROM.write(EEPROM_ADDRESS_SS_TIMEOUT, screensaverTimeoutIndex);
  EEPROM.write(EEPROM_ADDRESS_SS_MAGIC, SS_EEPROM_MAGIC_VALUE);
  EEPROM.commit();
}

void screensaverCycleTimeout() {
  screensaverSetTimeoutIndex((screensaverTimeoutIndex + 1) % screensaverTimeoutCount);
}

void screensaverStart() {
  if (s_active) return;

  size_t bufSize = (size_t)u8g2.getBufferTileWidth() * u8g2.getBufferTileHeight() * 8;
  if (bufSize <= sizeof(s_savedBuffer) && u8g2.getBufferPtr() != nullptr) {
    memcpy(s_savedBuffer, u8g2.getBufferPtr(), bufSize);
    s_bufferSaved = true;
  } else {
    s_bufferSaved = false;
  }

  s_active = true;
  unsigned long now = millis();
  s_startedAt = now;
  s_lastFrameAt = 0; // force immediate draw on next tick
  s_lastCycleSwitchAt = now;
  s_cycleSubMode = SS_MODE_DASAI_MOCHI;
  s_initedMatrix = false;
  s_initedWarp = false;
  s_initedRadar = false;
  s_initedBounce = false;
}

void screensaverStop(bool restoreBuffer, bool flushDisplay) {
  if (!s_active) return;
  s_active = false;

  if (restoreBuffer && s_bufferSaved && u8g2.getBufferPtr() != nullptr) {
    size_t bufSize = (size_t)u8g2.getBufferTileWidth() * u8g2.getBufferTileHeight() * 8;
    if (bufSize <= sizeof(s_savedBuffer)) {
      memcpy(u8g2.getBufferPtr(), s_savedBuffer, bufSize);
      if (flushDisplay) {
        u8g2.sendBuffer();
        displayMirrorSend(u8g2);
      }
    }
  }
  s_bufferSaved = false;
}

bool screensaverIsActive() {
  return s_active;
}

// ============================================================
// 1. DASAI MOCHI — Animated OLED Cyber Companion
// ============================================================
enum MochiMood : uint8_t {
  MOCHI_CHILL = 0,
  MOCHI_HAPPY,
  MOCHI_VISOR,
  MOCHI_WINK,
  MOCHI_SLEEPY,
  MOCHI_UWU,
  MOCHI_SURPRISED,
  MOCHI_GLITCH,
  MOCHI_MOOD_COUNT
};

static void drawMochiBezel(int ox, int oy) {
  // Glossy chassis outline + mini top antenna nubs
  u8g2.drawRFrame(6 + ox / 2, 4 + oy / 2, 116, 56, 11);
  u8g2.drawRFrame(8 + ox / 2, 6 + oy / 2, 112, 52, 9);
  // Subtle ear/antenna ticks on top edge
  u8g2.drawBox(22 + ox / 2, 2 + oy / 2, 10, 2);
  u8g2.drawBox(96 + ox / 2, 2 + oy / 2, 10, 2);
}

static void drawMochiRoundEye(int cx, int cy, int pxOff, int pyOff, bool squintHalf) {
  if (squintHalf) {
    u8g2.drawRBox(cx - 11, cy - 2, 22, 6, 2);
    return;
  }
  // Glowing outer round eye
  u8g2.drawRBox(cx - 11, cy - 11, 22, 22, 6);
  // Cutout gleam/pupil in drawColor(0)
  u8g2.setDrawColor(0);
  u8g2.drawDisc(cx + 3 + pxOff, cy - 4 + pyOff, 3);
  u8g2.drawBox(cx - 6 + pxOff, cy + 3 + pyOff, 3, 2);
  u8g2.setDrawColor(1);
}

static void drawMochiCheeks(int lx, int rx, int cy) {
  for (int i = 0; i < 3; i++) {
    int dx = i * 4;
    u8g2.drawLine(lx - 4 + dx, cy + 3, lx - 2 + dx, cy);
    u8g2.drawLine(rx - 4 + dx, cy + 3, rx - 2 + dx, cy);
  }
}

static void renderDasaiMochi(unsigned long now) {
  static unsigned long lastMoodChange = 0;
  static MochiMood mood = MOCHI_CHILL;
  static unsigned long nextBlinkAt = 0;
  static unsigned long blinkEndAt = 0;

  if (lastMoodChange == 0) {
    lastMoodChange = now;
    nextBlinkAt = now + 2200;
  }

  unsigned long moodDur = (mood == MOCHI_GLITCH) ? 650 : 2800;
  if (now - lastMoodChange >= moodDur) {
    lastMoodChange = now;
    uint8_t next = (uint8_t)random(MOCHI_MOOD_COUNT);
    if (next == (uint8_t)mood) {
      next = (next + 1) % MOCHI_MOOD_COUNT;
    }
    mood = (MochiMood)next;
  }

  bool isBlinking = false;
  if (now >= nextBlinkAt) {
    if (blinkEndAt == 0) {
      blinkEndAt = now + 130;
    }
    if (now < blinkEndAt) {
      isBlinking = true;
    } else {
      blinkEndAt = 0;
      nextBlinkAt = now + 2000 + (unsigned long)random(2200);
    }
  }

  // Gentle organic head drift (+-2px X, +-1px Y) for burn-in protection + life
  float phase = (now % 4000) * (2.0f * 3.14159f / 4000.0f);
  int ox = (int)roundf(sinf(phase) * 2.0f);
  int oy = (int)roundf(cosf(phase * 2.0f) * 1.0f);

  // Periodic pupil glance
  int glanceIdx = (now / 950) % 4;
  int pxOff = (glanceIdx == 1) ? -2 : (glanceIdx == 2 ? 2 : 0);
  int pyOff = (glanceIdx == 3) ? 1 : 0;

  u8g2.clearBuffer();
  drawMochiBezel(ox, oy);

  int lx = 41 + ox;
  int rx = 87 + ox;
  int ey = 28 + oy;

  if (isBlinking && mood != MOCHI_VISOR && mood != MOCHI_GLITCH) {
    // Clean closed-eye horizontal visor blink
    u8g2.drawRBox(lx - 11, ey - 1, 22, 3, 1);
    u8g2.drawRBox(rx - 11, ey - 1, 22, 3, 1);
    // Tiny smile
    u8g2.drawLine(58 + ox, 45 + oy, 64 + ox, 47 + oy);
    u8g2.drawLine(64 + ox, 47 + oy, 70 + ox, 45 + oy);
  } else {
    switch (mood) {
      case MOCHI_CHILL: {
        drawMochiRoundEye(lx, ey, pxOff, pyOff, false);
        drawMochiRoundEye(rx, ey, pxOff, pyOff, false);
        // Cute 'w' cat smile
        int mx = 64 + ox, my = 45 + oy;
        u8g2.drawLine(mx - 8, my - 1, mx - 4, my + 2);
        u8g2.drawLine(mx - 4, my + 2, mx,     my - 1);
        u8g2.drawLine(mx,     my - 1, mx + 4, my + 2);
        u8g2.drawLine(mx + 4, my + 2, mx + 8, my - 1);
        drawMochiCheeks(lx - 6, rx + 6, ey + 13);
        break;
      }

      case MOCHI_HAPPY: {
        // Thick cheerful ^  ^ arches
        for (int t = 0; t < 3; t++) {
          u8g2.drawLine(lx - 10, ey + 4 + t, lx, ey - 7 + t);
          u8g2.drawLine(lx, ey - 7 + t, lx + 10, ey + 4 + t);
          u8g2.drawLine(rx - 10, ey + 4 + t, rx, ey - 7 + t);
          u8g2.drawLine(rx, ey - 7 + t, rx + 10, ey + 4 + t);
        }
        // Big open smile
        u8g2.drawDisc(64 + ox, 44 + oy, 5, U8G2_DRAW_LOWER_LEFT | U8G2_DRAW_LOWER_RIGHT);
        u8g2.drawHLine(58 + ox, 43 + oy, 13);
        drawMochiCheeks(lx - 6, rx + 6, ey + 12);
        // Twinkle sparkle
        int sp = (now / 250) % 2;
        if (sp == 0) {
          u8g2.drawLine(104 + ox, 13 + oy, 108 + ox, 13 + oy);
          u8g2.drawLine(106 + ox, 11 + oy, 106 + ox, 15 + oy);
        } else {
          u8g2.drawPixel(22 + ox, 13 + oy);
        }
        break;
      }

      case MOCHI_VISOR: {
        // Cyberpunk scanner visor bar across eyes!
        u8g2.drawRFrame(24 + ox, ey - 7, 80, 14, 4);
        u8g2.drawRFrame(26 + ox, ey - 5, 76, 10, 3);
        int beamX = 28 + ox + ((now / 22) % 66);
        u8g2.drawBox(beamX, ey - 3, 10, 6);
        // Smirk + mini cyber text
        u8g2.drawLine(56 + ox, 46 + oy, 68 + ox, 46 + oy);
        u8g2.drawLine(68 + ox, 46 + oy, 72 + ox, 43 + oy);
        u8g2.setFont(u8g2_font_4x6_tr);
        u8g2.drawStr(14 + ox / 2, 54 + oy / 2, "SYS:OK");
        break;
      }

      case MOCHI_WINK: {
        drawMochiRoundEye(lx, ey, 2, 0, false);
        // Playful '>' wink on right eye
        for (int t = 0; t < 3; t++) {
          u8g2.drawLine(rx - 9, ey - 5 + t, rx + 4, ey + t);
          u8g2.drawLine(rx + 4, ey + t, rx - 9, ey + 5 + t);
        }
        // Cheeky ':3' curve mouth
        u8g2.drawLine(58 + ox, 46 + oy, 64 + ox, 44 + oy);
        u8g2.drawLine(64 + ox, 44 + oy, 71 + ox, 47 + oy);
        // Tiny heart/spark
        if ((now / 300) % 2 == 0) {
          u8g2.drawBox(102 + ox, 14 + oy, 2, 2);
          u8g2.drawBox(106 + ox, 14 + oy, 2, 2);
          u8g2.drawBox(103 + ox, 16 + oy, 4, 2);
        }
        break;
      }

      case MOCHI_SLEEPY: {
        // Heavy half-lidded eyes
        drawMochiRoundEye(lx, ey + 3, 0, 0, true);
        drawMochiRoundEye(rx, ey + 3, 0, 0, true);
        // Little sleepy 'o' mouth
        u8g2.drawCircle(64 + ox, 46 + oy, 3);
        // Rising Z z z
        int rise = (now / 120) % 10;
        u8g2.setFont(u8g2_font_5x8_tr);
        u8g2.drawStr(100 + ox, 22 + oy - (rise / 2), "z");
        u8g2.setFont(u8g2_font_6x10_tr);
        u8g2.drawStr(106 + ox, 16 + oy - (rise / 3), "Z");
        break;
      }

      case MOCHI_UWU: {
        // Squeezed >  < anime eyes
        for (int t = 0; t < 2; t++) {
          u8g2.drawLine(lx - 9, ey - 6 + t, lx + 6, ey + t);
          u8g2.drawLine(lx + 6, ey + t, lx - 9, ey + 6 + t);
          u8g2.drawLine(rx + 9, ey - 6 + t, rx - 6, ey + t);
          u8g2.drawLine(rx - 6, ey + t, rx + 9, ey + 6 + t);
        }
        // Bouncy UwU wave mouth
        int mx = 64 + ox, my = 44 + oy;
        u8g2.drawLine(mx - 8, my, mx - 4, my + 3);
        u8g2.drawLine(mx - 4, my + 3, mx, my);
        u8g2.drawLine(mx, my, mx + 4, my + 3);
        u8g2.drawLine(mx + 4, my + 3, mx + 8, my);
        drawMochiCheeks(lx - 5, rx + 5, ey + 13);
        break;
      }

      case MOCHI_SURPRISED: {
        u8g2.drawCircle(lx, ey, 11);
        u8g2.drawCircle(lx, ey, 10);
        u8g2.drawDisc(lx + pxOff, ey, 4);
        u8g2.drawCircle(rx, ey, 11);
        u8g2.drawCircle(rx, ey, 10);
        u8g2.drawDisc(rx + pxOff, ey, 4);
        u8g2.drawCircle(64 + ox, 47 + oy, 4);
        u8g2.setFont(u8g2_font_6x10_tr);
        u8g2.drawStr(106 + ox, 19 + oy, "!");
        break;
      }

      case MOCHI_GLITCH: {
        int gx = (int)random(-4, 5);
        // X  X glitch eyes + scan tears
        for (int t = 0; t < 2; t++) {
          u8g2.drawLine(lx - 8 + gx, ey - 8 + t, lx + 8 + gx, ey + 8 + t);
          u8g2.drawLine(lx + 8 + gx, ey - 8 + t, lx - 8 + gx, ey + 8 + t);
          u8g2.drawLine(rx - 8 - gx, ey - 8 + t, rx + 8 - gx, ey + 8 + t);
          u8g2.drawLine(rx + 8 - gx, ey - 8 + t, rx - 8 - gx, ey + 8 + t);
        }
        u8g2.drawHLine(52 - gx, 46 + oy, 24);
        for (int i = 0; i < 4; i++) {
          int sy = (int)random(8, 56);
          int sx = (int)random(12, 95);
          u8g2.drawHLine(sx, sy, (int)random(10, 30));
        }
        break;
      }

      default:
        break;
    }
  }

  u8g2.sendBuffer();
  displayMirrorSend(u8g2);
}

// ============================================================
// 2. MATRIX RAIN — Digital Rain Waterfall
// ============================================================
static const int MATRIX_COLS = 21;
static int16_t m_yPosFP[MATRIX_COLS];   // 1/16 pixel units
static uint8_t m_speedFP[MATRIX_COLS];  // step per frame
static uint8_t m_len[MATRIX_COLS];
static uint8_t m_seed[MATRIX_COLS];

static char pickMatrixGlyph(uint8_t col, uint8_t row, uint8_t tick) {
  static const char glyphs[] = "0123456789ABCDEF@#$%&*+:<>/=?!";
  uint8_t idx = (col * 37u + row * 19u + m_seed[col] + (tick / 6u)) % (sizeof(glyphs) - 1);
  return glyphs[idx];
}

static void initMatrixRain() {
  for (int i = 0; i < MATRIX_COLS; i++) {
    m_yPosFP[i]  = -(int16_t)random(0, 64) * 16;
    m_speedFP[i] = (uint8_t)random(16, 42); // 1.0 to 2.6 px/frame
    m_len[i]     = (uint8_t)random(4, 10);
    m_seed[i]    = (uint8_t)random(0, 255);
  }
  s_initedMatrix = true;
}

static void renderMatrixRain(unsigned long now) {
  if (!s_initedMatrix) initMatrixRain();

  u8g2.clearBuffer();
  u8g2.setFont(u8g2_font_5x8_tr);
  uint8_t tick = (uint8_t)(now / 60);

  for (int c = 0; c < MATRIX_COLS; c++) {
    m_yPosFP[c] += m_speedFP[c];
    int headRow = (m_yPosFP[c] >> 4) / 8;
    if ((headRow - (int)m_len[c]) * 8 > 72) {
      m_yPosFP[c]  = -(int16_t)random(0, 28) * 16;
      m_speedFP[c] = (uint8_t)random(16, 42);
      m_len[c]     = (uint8_t)random(4, 10);
      m_seed[c]    = (uint8_t)random(0, 255);
      continue;
    }

    int x = 1 + c * 6;
    for (int k = 0; k < (int)m_len[c]; k++) {
      int row = headRow - k;
      int y = row * 8;
      if (y < -7 || y > 72) continue;

      char ch[2] = { pickMatrixGlyph((uint8_t)c, (uint8_t)row, tick), '\0' };
      if (k == 0) {
        // Highlight bright head character inside inverse 5x8 glow chip
        if (y >= 0 && y <= 63) {
          u8g2.drawBox(x, max(0, y - 7), 5, 8);
          u8g2.setDrawColor(0);
          u8g2.drawStr(x, y, ch);
          u8g2.setDrawColor(1);
        }
      } else if (k >= (int)m_len[c] - 2) {
        // Fading tail dots
        if (y - 3 >= 0 && y - 3 < 64) {
          u8g2.drawPixel(x + 2, y - 3);
          if (k == (int)m_len[c] - 2 && y - 6 >= 0) {
            u8g2.drawPixel(x + 2, y - 6);
          }
        }
      } else {
        u8g2.drawStr(x, y, ch);
      }
    }
  }

  u8g2.sendBuffer();
  displayMirrorSend(u8g2);
}

// ============================================================
// 3. CYBER WARP — 3D Starfield
// ============================================================
static const int WARP_STARS = 36;
static float w_x[WARP_STARS];
static float w_y[WARP_STARS];
static float w_z[WARP_STARS];
static float w_pz[WARP_STARS];

static void respawnStar(int i, bool initial) {
  w_x[i] = (float)random(-64, 65);
  w_y[i] = (float)random(-36, 37);
  if (w_x[i] == 0.0f && w_y[i] == 0.0f) w_x[i] = 4.0f;
  w_z[i]  = initial ? (float)random(8, 64) : 64.0f;
  w_pz[i] = w_z[i];
}

static void initWarp() {
  for (int i = 0; i < WARP_STARS; i++) respawnStar(i, true);
  s_initedWarp = true;
}

static void renderCyberWarp(unsigned long now) {
  if (!s_initedWarp) initWarp();
  u8g2.clearBuffer();

  for (int i = 0; i < WARP_STARS; i++) {
    w_pz[i] = w_z[i];
    w_z[i] -= 1.6f;
    if (w_z[i] <= 1.5f) {
      respawnStar(i, false);
      continue;
    }

    int sx  = 64 + (int)((w_x[i] * 52.0f) / w_z[i]);
    int sy  = 32 + (int)((w_y[i] * 52.0f) / w_z[i]);
    int psx = 64 + (int)((w_x[i] * 52.0f) / w_pz[i]);
    int psy = 32 + (int)((w_y[i] * 52.0f) / w_pz[i]);

    if (sx < 0 || sx >= 128 || sy < 0 || sy >= 64) {
      respawnStar(i, false);
      continue;
    }

    u8g2.drawLine(psx, psy, sx, sy);
    if (w_z[i] < 18.0f) {
      u8g2.drawBox(sx, sy, 2, 2);
    }
  }

  // Subtle corner cyber framing + mini tag
  u8g2.drawLine(0, 0, 8, 0);   u8g2.drawLine(0, 0, 0, 8);
  u8g2.drawLine(119, 0, 127, 0); u8g2.drawLine(127, 0, 127, 8);
  u8g2.drawLine(0, 63, 8, 63); u8g2.drawLine(0, 55, 0, 63);
  u8g2.drawLine(119, 63, 127, 63); u8g2.drawLine(127, 55, 127, 63);
  u8g2.setFont(u8g2_font_4x6_tr);
  u8g2.drawStr(4, 60, "HACKBOX // WARP");

  (void)now;
  u8g2.sendBuffer();
  displayMirrorSend(u8g2);
}

// ============================================================
// 4. PULSE RADAR — Tactical RF Sweep Display
// ============================================================
static float r_angle = 0.0f;
struct RadarTarget { int8_t dx; int8_t dy; uint8_t life; };
static RadarTarget r_blips[5];

static void initRadar() {
  for (int i = 0; i < 5; i++) {
    float a = (float)random(0, 628) / 100.0f;
    float r = (float)random(6, 26);
    r_blips[i].dx = (int8_t)(cosf(a) * r);
    r_blips[i].dy = (int8_t)(sinf(a) * r);
    r_blips[i].life = (uint8_t)random(10, 60);
  }
  s_initedRadar = true;
}

static void renderRadar(unsigned long now) {
  if (!s_initedRadar) initRadar();
  u8g2.clearBuffer();

  const int cx = 34;
  const int cy = 32;
  const int maxR = 29;

  u8g2.drawCircle(cx, cy, maxR);
  u8g2.drawCircle(cx, cy, 19);
  u8g2.drawCircle(cx, cy, 9);
  u8g2.drawHLine(cx - maxR, cy, maxR * 2 + 1);
  u8g2.drawVLine(cx, cy - maxR, maxR * 2 + 1);

  r_angle += 0.14f;
  if (r_angle >= 6.28318f) r_angle -= 6.28318f;

  int sx = cx + (int)(cosf(r_angle) * (maxR - 1));
  int sy = cy + (int)(sinf(r_angle) * (maxR - 1));
  u8g2.drawLine(cx, cy, sx, sy);
  // Trail echo beam
  int tx = cx + (int)(cosf(r_angle - 0.12f) * (maxR - 3));
  int ty = cy + (int)(sinf(r_angle - 0.12f) * (maxR - 3));
  u8g2.drawLine(cx, cy, tx, ty);

  // Check contact ping sweeps
  for (int i = 0; i < 5; i++) {
    float ba = atan2f((float)r_blips[i].dy, (float)r_blips[i].dx);
    if (ba < 0.0f) ba += 6.28318f;
    float diff = fabsf(ba - r_angle);
    if (diff < 0.20f) {
      r_blips[i].life = 28;
    } else if (r_blips[i].life > 0) {
      r_blips[i].life--;
    } else if (random(100) < 3) {
      float na = (float)random(0, 628) / 100.0f;
      float nr = (float)random(6, 26);
      r_blips[i].dx = (int8_t)(cosf(na) * nr);
      r_blips[i].dy = (int8_t)(sinf(na) * nr);
    }

    if (r_blips[i].life > 0) {
      int bx = cx + r_blips[i].dx;
      int by = cy + r_blips[i].dy;
      if (r_blips[i].life > 18) {
        u8g2.drawCircle(bx, by, 2);
      }
      u8g2.drawBox(bx - 1, by - 1, 2, 2);
    }
  }

  // Telemetry panel on right
  u8g2.drawVLine(69, 4, 56);
  u8g2.setFont(u8g2_font_5x8_tr);
  u8g2.drawStr(74, 12, "RF RADAR");
  u8g2.drawHLine(74, 15, 50);

  u8g2.setFont(u8g2_font_4x6_tr);
  int deg = (int)((r_angle * 180.0f) / 3.14159f) % 360;
  char buf[20];
  snprintf(buf, sizeof(buf), "AZIM : %03d", deg);
  u8g2.drawStr(74, 26, buf);
  snprintf(buf, sizeof(buf), "CH   : 2.4G");
  u8g2.drawStr(74, 35, buf);
  snprintf(buf, sizeof(buf), "LOCK : IDLE");
  u8g2.drawStr(74, 44, buf);

  // Mini animated spectrum bars
  for (int b = 0; b < 8; b++) {
    int h = 2 + (int)((now / 80 + b * 3) % 9);
    u8g2.drawBox(75 + b * 6, 60 - h, 4, h);
  }

  u8g2.sendBuffer();
  displayMirrorSend(u8g2);
}

// ============================================================
// 5. HACKBOX BOUNCE — Cyber DVD Screensaver Badge
// ============================================================
static float b_x = 18.0f, b_y = 14.0f;
static float b_vx = 1.6f, b_vy = 1.0f;
static unsigned long b_flashUntil = 0;

static void initBounce() {
  b_x = 18.0f;
  b_y = 14.0f;
  b_vx = 1.55f;
  b_vy = 0.95f;
  b_flashUntil = 0;
  s_initedBounce = true;
}

static void renderBounce(unsigned long now) {
  if (!s_initedBounce) initBounce();
  const int bw = 62;
  const int bh = 22;

  b_x += b_vx;
  b_y += b_vy;

  bool hit = false;
  if (b_x <= 0.0f) {
    b_x = 0.0f;
    b_vx = fabsf(b_vx);
    hit = true;
  } else if (b_x + bw >= 127.0f) {
    b_x = 127.0f - bw;
    b_vx = -fabsf(b_vx);
    hit = true;
  }

  if (b_y <= 0.0f) {
    b_y = 0.0f;
    b_vy = fabsf(b_vy);
    hit = true;
  } else if (b_y + bh >= 63.0f) {
    b_y = 63.0f - bh;
    b_vy = -fabsf(b_vy);
    hit = true;
  }

  if (hit) b_flashUntil = now + 180;

  int x = (int)b_x;
  int y = (int)b_y;
  bool inv = (now < b_flashUntil);

  u8g2.clearBuffer();
  if (inv) {
    u8g2.drawRBox(x, y, bw, bh, 4);
    u8g2.setDrawColor(0);
  } else {
    u8g2.drawRFrame(x, y, bw, bh, 4);
    u8g2.drawRFrame(x + 1, y + 1, bw - 2, bh - 2, 3);
  }

  u8g2.setFont(u8g2_font_helvB08_tr);
  u8g2.drawStr(x + 7, y + 11, "HACKBOX");
  u8g2.setFont(u8g2_font_4x6_tr);
  u8g2.drawStr(x + 19, y + 19, HACKBOX_VERSION);
  u8g2.setDrawColor(1);

  u8g2.sendBuffer();
  displayMirrorSend(u8g2);
}

// ============================================================
// MAIN SCREENSAVER LOOP
// ============================================================
void screensaverLoop() {
  if (!s_active) return;

  unsigned long now = millis();
  if (s_lastFrameAt != 0 && (now - s_lastFrameAt) < SS_FRAME_INTERVAL_MS) {
    return;
  }
  s_lastFrameAt = now;

  uint8_t activeMode = screensaverMode;
  if (activeMode == SS_MODE_CYCLE) {
    if (now - s_lastCycleSwitchAt >= SS_CYCLE_INTERVAL_MS) {
      s_lastCycleSwitchAt = now;
      s_cycleSubMode++;
      if (s_cycleSubMode > SS_MODE_BOUNCE) {
        s_cycleSubMode = SS_MODE_DASAI_MOCHI;
      }
      // Quick cyber horizontal transition bar
      u8g2.clearBuffer();
      u8g2.drawHLine(0, 31, 128);
      u8g2.drawHLine(0, 32, 128);
      u8g2.sendBuffer();
      delay(45);
    }
    activeMode = s_cycleSubMode;
  }

  switch (activeMode) {
    case SS_MODE_DASAI_MOCHI:
      renderDasaiMochi(now);
      break;
    case SS_MODE_MATRIX:
      renderMatrixRain(now);
      break;
    case SS_MODE_WARP:
      renderCyberWarp(now);
      break;
    case SS_MODE_RADAR:
      renderRadar(now);
      break;
    case SS_MODE_BOUNCE:
      renderBounce(now);
      break;
    default:
      renderDasaiMochi(now);
      break;
  }
}

// ============================================================
// BOOT SEQUENCE: 2s Hacker Logo Animation + 2s Info Display
// ============================================================
static void drainReleasedButtonsBoot() {
  unsigned long t0 = millis();
  while (anyButtonPressed() && (millis() - t0) < 1200) {
    delay(5);
    yield();
  }
  delay(30);
}

void playStartupHackerAnimation(const unsigned char* logoXbm) {
  if (logoXbm == nullptr) return;

  const unsigned long totalMs = 2000;
  unsigned long startAt = millis();
  bool armSkip = !anyButtonPressed();
  const char hexChars[] = "0123456789ABCDEF";
  int frame = 0;

  while (true) {
    unsigned long elapsed = millis() - startAt;
    if (elapsed >= totalMs) break;

    if (!armSkip && !anyButtonPressed()) {
      armSkip = true;
    } else if (armSkip && elapsed > 180 && anyButtonPressed()) {
      drainReleasedButtonsBoot();
      break;
    }

    u8g2.clearBuffer();

    // Draw HackBox logo centered on 128x64
    u8g2.drawXBMP(0, 0, 128, 64, logoXbm);

    if (elapsed < 850) {
      // Progressive cyber laser reveal wipe (top -> bottom)
      int scanY = (int)((elapsed * 64UL) / 850UL);
      if (scanY < 63) {
        u8g2.setDrawColor(0);
        u8g2.drawBox(26, scanY + 1, 76, 63 - scanY);
        u8g2.setDrawColor(1);
        u8g2.drawHLine(18, scanY, 92);
        // Glitch scan fragment along laser edge
        int gx = 20 + ((frame * 19) % 52);
        u8g2.drawHLine(gx, min(63, scanY + 2), 18);
      }
    } else if (elapsed > 1750) {
      // Crisp CRT horizontal closing shutter transition into Screen 2
      int shut = (int)(((elapsed - 1750) * 32UL) / 250UL);
      u8g2.setDrawColor(0);
      if (shut > 0) {
        u8g2.drawBox(0, 0, 128, shut);
        u8g2.drawBox(0, 64 - shut, 128, shut);
      }
      u8g2.setDrawColor(1);
      u8g2.drawHLine(0, shut, 128);
      u8g2.drawHLine(0, 63 - shut, 128);
    } else {
      // Brief mid-boot hacker glitch pulse at 1120..1200ms
      if (elapsed > 1120 && elapsed < 1200) {
        int bandY = 18 + ((frame * 11) % 24);
        u8g2.setDrawColor(2); // XOR invert glitch slice
        u8g2.drawBox(26, bandY, 76, 5);
        u8g2.setDrawColor(1);
      }
    }

    // Animated chamfered HUD corner brackets (converge smoothly over first 400ms)
    int inset = (elapsed < 400) ? (int)(6 - (elapsed * 6UL) / 400UL) : 0;
    u8g2.drawLine(inset, inset, inset + 10, inset);
    u8g2.drawLine(inset, inset, inset, inset + 10);
    u8g2.drawLine(127 - inset - 10, inset, 127 - inset, inset);
    u8g2.drawLine(127 - inset, inset, 127 - inset, inset + 10);
    u8g2.drawLine(inset, 63 - inset, inset + 10, 63 - inset);
    u8g2.drawLine(inset, 63 - inset - 10, inset, 63 - inset);
    u8g2.drawLine(127 - inset - 10, 63 - inset, 127 - inset, 63 - inset);
    u8g2.drawLine(127 - inset, 63 - inset - 10, 127 - inset, 63 - inset);

    // Side cyber binary/hex rain telemetry in clear side columns (x=3..22 & 105..124)
    u8g2.setFont(u8g2_font_4x6_tr);
    for (int col = 0; col < 3; col++) {
      int lx = 4 + col * 6;
      int rx = 108 + col * 6;
      int ly = 14 + (((frame * 5) + col * 15) % 44);
      int ry = 14 + (((frame * 7) + col * 11 + 20) % 44);
      char lch[2] = { hexChars[(frame + col * 5) & 0x0F], '\0' };
      char rch[2] = { hexChars[(frame * 3 + col * 7) & 0x0F], '\0' };
      u8g2.drawStr(lx, ly, lch);
      u8g2.drawStr(rx, ry, rch);
    }

    // Bottom boot progress line along y=63 (outside logo bounds)
    int progW = (int)((elapsed * 84UL) / totalMs);
    if (progW > 84) progW = 84;
    u8g2.drawBox(22, 62, progW, 2);

    u8g2.sendBuffer();
    displayMirrorSend(u8g2);
    frame++;
    delay(38);
  }
}

void showStartupInfoScreen() {
  const unsigned long totalMs = 2000;
  unsigned long startAt = millis();
  bool armSkip = !anyButtonPressed();
  const char* weekday = getBuildWeekday();

  char dayLine[28];
  snprintf(dayLine, sizeof(dayLine), "BUILT: %s", weekday);

  char verLine[24];
  snprintf(verLine, sizeof(verLine), "VER %s // READY", HACKBOX_VERSION);

  while (true) {
    unsigned long elapsed = millis() - startAt;
    if (elapsed >= totalMs) break;

    if (!armSkip && !anyButtonPressed()) {
      armSkip = true;
    } else if (armSkip && elapsed > 180 && anyButtonPressed()) {
      drainReleasedButtonsBoot();
      break;
    }

    u8g2.clearBuffer();

    // Chamfered cyber HUD outer frame
    u8g2.drawLine(0, 2, 2, 0);     u8g2.drawHLine(2, 0, 124);    u8g2.drawLine(125, 0, 127, 2);
    u8g2.drawVLine(0, 2, 60);      u8g2.drawVLine(127, 2, 60);
    u8g2.drawLine(0, 61, 2, 63);   u8g2.drawHLine(2, 63, 124);   u8g2.drawLine(125, 63, 127, 61);

    // Top shell prompt line with blinking cursor
    u8g2.setFont(u8g2_font_4x6_tr);
    u8g2.drawStr(5, 9, "ROOT@HACKBOX:~#");
    if ((elapsed / 250) % 2 == 0) {
      u8g2.drawBox(67, 4, 4, 5);
    }
    u8g2.drawStr(94, 9, "[SYS:OK]");

    // Main inverted cyber banner: HACKBOX
    u8g2.drawBox(6, 12, 116, 20);
    // Cut corners off banner for tactical PCB look
    u8g2.setDrawColor(0);
    u8g2.drawBox(6, 12, 2, 2);
    u8g2.drawBox(120, 12, 2, 2);
    u8g2.drawBox(6, 30, 2, 2);
    u8g2.drawBox(120, 30, 2, 2);

    u8g2.setFont(u8g2_font_helvB14_tr);
    const char* name = "HACKBOX";
    int16_t nameW = u8g2.getUTF8Width(name);
    u8g2.drawStr((128 - nameW) / 2, 29, name);
    u8g2.setDrawColor(1);

    // Day built (weekday only — NO numeric calendar date!)
    u8g2.setFont(u8g2_font_6x10_tr);
    int16_t dayW = u8g2.getUTF8Width(dayLine);
    u8g2.drawStr((128 - dayW) / 2, 44, dayLine);

    // Dotted cyber telemetry divider
    for (int dx = 8; dx < 120; dx += 4) {
      u8g2.drawPixel(dx, 48);
    }

    // Version badge line
    u8g2.setFont(u8g2_font_5x8_tr);
    int16_t verW = u8g2.getUTF8Width(verLine);
    u8g2.drawStr((128 - verW) / 2, 59, verLine);

    u8g2.sendBuffer();
    displayMirrorSend(u8g2);
    delay(45);
  }
}
