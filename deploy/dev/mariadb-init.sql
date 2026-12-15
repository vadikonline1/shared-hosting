-- Same account install.sh creates, reachable from the panel container.
CREATE USER IF NOT EXISTS 'hpanel'@'%' IDENTIFIED BY 'hpanel-dev';
GRANT ALL PRIVILEGES ON *.* TO 'hpanel'@'%' WITH GRANT OPTION;
FLUSH PRIVILEGES;
