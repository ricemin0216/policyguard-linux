<?php
$name = $_GET["file"];
$path = "/srv/reports/" . $name;
readfile($path); // EXPECT_FINDING
