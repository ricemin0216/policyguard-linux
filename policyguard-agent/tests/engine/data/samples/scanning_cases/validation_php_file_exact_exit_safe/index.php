<?php
$name = $_GET["file"];
if ($name !== "guide.txt") { exit; }
file_get_contents("/srv/public/" . $name);
