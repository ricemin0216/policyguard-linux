<?php
$email = $_POST["email"];
$query = "SELECT * FROM accounts WHERE email = '" . $email . "'";
$pdo->query($query); // EXPECT_FINDING
