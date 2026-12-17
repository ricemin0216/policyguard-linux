<?php
$value = $_GET["id"];
$sql = "SELECT * FROM users WHERE id=" . $value;
mysqli_query($db, $sql); // EXPECT_FINDING
