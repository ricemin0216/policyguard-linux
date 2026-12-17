import logging
def login(user, password):
    authenticated = authenticate(user, password)
    logging.info("login user=%s password=[redacted]", user)
    return authenticated
