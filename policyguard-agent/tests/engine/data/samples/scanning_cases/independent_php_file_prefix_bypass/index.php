<?php
$name = $_GET["file"];
if (!str_starts_with($name, "public")) { exit; }
readfile("/srv/public/" . $name);
