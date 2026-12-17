<?php
$name = $_GET["file"];
if (strpos($name, "public") === false) { exit; }
readfile("/srv/public/" . $name);  // EXPECT_FINDING
