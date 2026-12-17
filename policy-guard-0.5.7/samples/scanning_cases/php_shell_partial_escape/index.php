<?php
$first = $_GET["first"];
$second = $_GET["second"];
exec("printf %s %s " . escapeshellarg($first) . " " . $second);  // EXPECT_FINDING
