# femu

femu exists to validate firmware. A clean log must mean the firmware did the right thing.

- Model hardware from the datasheet, the PPR, or what vendor firmware does on the real board. Never hardcode tables, routes, or responses to quiet a warning.
- When the log complains, decide first whether the firmware or the model is wrong. Fix that one.
- A machine is done when its firmware boots Linux. New infrastructure is not a milestone.
