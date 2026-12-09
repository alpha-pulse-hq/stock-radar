# Private Market Radar (AES-256-GCM Encrypted)

End-to-end AES-256-GCM (`PBKDF2-HMAC-SHA256`) encrypted intraday anomaly & attribution web terminal.
All portfolio configurations, valuation anchors, and historical attribution logs are stored exclusively as authenticated ciphertext (`*.enc.json`) and decrypted locally inside the browser via WebCrypto API.
