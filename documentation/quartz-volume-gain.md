# Default DirectShow audio volume compensation

The built-in quartz DirectSound renderer applies 50 dB of compensation by
default to every application using this renderer. No environment variable,
registry entry, or executable-name matching is required.

Valid volume requests receive an offset of 5000, in hundredths of a decibel,
capped at 0 dB. An explicit -10000 remains muted. Thus -7500 becomes -2500,
while -5000 through 0 become 0. IBasicAudio::get_Volume still reports the
requested value. Invalid requests are rejected as before. Compensation
applies when connecting a buffer and when changing volume during playback.

This is a distribution compatibility policy for excessive attenuation, not
a correction to the DirectShow decibel specification. It changes the volume
curve of all audio using this renderer, including audio-only playback.
Requests from -5000 through 0 are equally loud, and fades close to mute are
changed. The renderer does not amplify above the original signal level.

External quartz renderers and applications using DirectSound directly are
unaffected. The modified built-in quartz must be loaded for this to apply.
