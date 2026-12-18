<?php
$name = $_GET["name"];
$allowed = ["report.pdf", "summary.pdf"];
if (!in_array($name, $allowed, true)) { exit; }
readfile("/srv/files/" . $name);
