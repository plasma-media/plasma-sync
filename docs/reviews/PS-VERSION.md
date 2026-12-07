# PS-VERSION

Tagged image builds pass the metadata version without its leading `v` to the existing Go linker version variable. Main and other non-tag builds use `0.0.0-edge+<commit SHA>`. The info endpoint test injects `0.1.0` and checks the returned version. No new tag was created.
