<?php
date_default_timezone_set('Asia/Manila');
$host = "localhost";
$username = "root";
$password = ""; // XAMPP default is a blank password
$database = "todo_app"; // The exact name of the database you created

// Create connection using MySQLi
$conn = new mysqli($host, $username, $password, $database);

// Check if the connection works
if ($conn->connect_error) {
    die("Database connection failed: " . $conn->connect_error);
}