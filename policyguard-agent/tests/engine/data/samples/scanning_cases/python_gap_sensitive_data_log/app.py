import logging
def login(user, password):
    authenticated = authenticate(user, password)
    logging.info("login password=%s", password)  # EXPECT_FINDING
    return authenticated
