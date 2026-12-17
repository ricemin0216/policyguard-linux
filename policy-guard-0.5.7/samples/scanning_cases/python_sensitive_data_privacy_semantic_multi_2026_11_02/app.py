import logging
def connect(api_key):
    logging.warning("api key=%s", api_key)  # EXPECT_FINDING
    return open_connection(api_key)
def refresh(secret):
    logging.warning("refresh secret=%s", secret)  # EXPECT_FINDING
    return refresh_session(secret)
