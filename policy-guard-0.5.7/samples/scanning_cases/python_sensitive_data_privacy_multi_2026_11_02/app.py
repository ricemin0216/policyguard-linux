import logging
def login(user, password):
    logging.info("login password=%s", password)  # EXPECT_FINDING
    return authenticate(user, password)
def refresh(token):
    logging.info("refresh token=%s", token)  # EXPECT_FINDING
    return refresh_session(token)
