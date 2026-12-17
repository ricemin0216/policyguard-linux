import logging
def login(user, password):
    logging.info("login password=[redacted]")
    return authenticate(user, password)
def refresh(token):
    logging.info("refresh token=[redacted]")
    return refresh_session(token)
