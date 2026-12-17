<?php
$filter = $_COOKIE["filter"];
$db->query("SELECT * FROM users WHERE name='" . $filter . "'"); // EXPECT_FINDING
