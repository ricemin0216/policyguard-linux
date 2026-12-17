<?php
$price = floatval($_GET["price"]);
mysqli_query($db, "SELECT * FROM products WHERE price=" . $price);
