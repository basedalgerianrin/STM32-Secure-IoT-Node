/*
 * tamper.h
 *
 *  Detects if the board is moved, using accelerometer readings (mg)
 *  No HAL code, so it can be tested on the laptop
 */
#ifndef TAMPER_H
#define TAMPER_H

#include <stdint.h>

#define TAMPER_THRESHOLD_MG 300   // how far an axis can move
#define TAMPER_CONSECUTIVE  2     // readings in a row to trip (ignores small bumps)

typedef struct {
	int16_t ref[3];    // x, y, z saved when ARMED
	uint8_t over;      // readings in a row over the threshold
	uint8_t armed;
	uint8_t tripped;   // stays on until DISARM
} tamper_t;

void tamper_arm(tamper_t *t, const int16_t xyz[3]);
void tamper_disarm(tamper_t *t);

// Check one reading, returns 1 when the alarm trips
int tamper_update(tamper_t *t, const int16_t xyz[3]);

#endif
