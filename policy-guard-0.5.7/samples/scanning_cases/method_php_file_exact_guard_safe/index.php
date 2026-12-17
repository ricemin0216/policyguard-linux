<?php
$name = $_GET["file"];
if ($name !== "public.txt") { throw new InvalidArgumentException("invalid file"); }
file_get_contents("/srv/public/" . $name);
