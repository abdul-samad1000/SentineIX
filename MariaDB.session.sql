CREATE DATABASE IF NOT EXISTS sentinelx;
USE sentinelx;

CREATE TABLE students (
    id INT AUTO_INCREMENT PRIMARY KEY,
    name VARCHAR(100),
    age INT
);

INSERT INTO students (name, age)
VALUES
('Abdul Samad', 19),
('Ali', 20),
('Sara', 21);

SELECT * FROM students;
