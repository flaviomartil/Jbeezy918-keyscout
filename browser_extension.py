"""Compatibility name for the local browser-extension bridge.

The implementation lives in browser_bridge.py and the unpacked extension in extension/.
"""
from browser_bridge import (  # noqa: F401
    BridgeError,
    BridgeHandler,
    HOST,
    PORT,
    TOKEN_HEADER,
    handle_save,
    main,
    make_server,
    origin_allowed,
    pairing_token,
    receive_key,
    reset_token,
    save_key,
    save_key_from_extension,
    serve,
    store_from_extension,
    token_ok,
    token_path,
)
