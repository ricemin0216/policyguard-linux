<?php
$input = $_REQUEST["cmd"];
$command = "printf " . $input;
passthru($command); // EXPECT_FINDING
