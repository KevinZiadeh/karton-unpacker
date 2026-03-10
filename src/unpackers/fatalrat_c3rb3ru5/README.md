# FatalRAT Unpacking with Unicorn Engine

[`@LittleRedBean2`](https://twitter.com/LittleRedBean2) posted about a malware they were sent on Telegram.

It's an executable that has an embedded ZIP encrypted archive, it will extract it and load that DLL into memory and execute an exported function and pass it's encrypted configuration to it.

The malware is actually a fully featured RAT and not just a stealer.

This `karton-unpacker` module will unpack the second stage DLL.

Tested with `b01719e59675236df1a0e1a78cdd97455c0cf18426c7ec0f52df1f3a78209f65`

**References:**
- https://twitter.com/LittleRedBean2/status/1391012054228742148
