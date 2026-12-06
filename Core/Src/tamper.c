/*
 * tamper.c
 *
 *  Tamper alarm logic (see tamper.h)
 */
#include "tamper.h"

void tamper_arm(tamper_t *t, const int16_t xyz[3])
{
	for (int i = 0; i < 3; i++) t->ref[i] = xyz[i];
	t->over = 0;
	t->tripped = 0;
	t->armed = 1;
}

void tamper_disarm(tamper_t *t)
{
	t->armed = 0;
	t->tripped = 0;
	t->over = 0;
}

int tamper_update(tamper_t *t, const int16_t xyz[3])
{
	int moved = 0;

	if (!t->armed || t->tripped) return 0;

	for (int i = 0; i < 3; i++) {
		int32_t diff = (int32_t)xyz[i] - t->ref[i];   // 32-bit so it can't overflow
		if (diff < 0) diff = -diff;
		if (diff > TAMPER_THRESHOLD_MG) moved = 1;
	}

	if (moved) t->over++;
	else       t->over = 0;          // must be in a row

	if (t->over >= TAMPER_CONSECUTIVE) {
		t->tripped = 1;
		return 1;
	}
	return 0;
}
