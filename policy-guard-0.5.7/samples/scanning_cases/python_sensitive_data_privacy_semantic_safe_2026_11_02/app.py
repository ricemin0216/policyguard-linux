import logging
def connect(api_key):
    logging.warning("api key=[redacted]")
    return open_connection(api_key)
def refresh(secret):
    logging.warning("refresh secret=[redacted]")
    return refresh_session(secret)
