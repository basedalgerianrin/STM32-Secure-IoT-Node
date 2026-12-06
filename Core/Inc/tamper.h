/*
 * tamper.h - physical tamper detection from accelerometer readings (mg).
 * Pure C (no HAL) so it can be unit-tested on a laptop.
 */
#ifndef TAMPER_H
#define TAMPER_H

#include <stdint.h>

#define TAMPER_THRESHOLD_MG 300   /* how far any axis may move from the reference */
#define TAMPER_CONSECUTIVE  2     /* readings in a row needed (filters desk bumps) */

typedef struct {
	int16_t ref[3];    /* x, y, z captured when ARMED */
	uint8_t over;      /* consecutive readings over threshold */
	uint8_t armed;
	uint8_t tripped;   /* latched until disarm */
} tamper_t;

void tamper_arm(tamper_t *t, const int16_t xyz[3]);
void tamper_disarm(tamper_t *t);

/* feed one reading; returns 1 only on the reading that trips the alarm */
int tamper_update(tamper_t *t, const int16_t xyz[3]);

#endif
