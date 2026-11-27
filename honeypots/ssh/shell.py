class HoneyTraceShell:

    def __init__(self):
        self.current_directory = "/root"
        self.username = "root"

        self.filesystem = {
            "/root": [
                "Desktop",
                "Documents",
                "Downloads",
                "scripts"
            ],
            "/home": ["user"],
            "/tmp": [],
            "/etc": [
                "hostname",
                "passwd",
                "hosts"
            ]
        }

    def execute(self, command):

        command = command.strip()

        if not command:
            return ""

        parts = command.split()
        cmd = parts[0]

        if cmd == "whoami":
            return self.username

        elif cmd == "pwd":
            return self.current_directory

        elif cmd == "hostname":
            return "honeytrace-server"

        elif cmd == "id":
            return "uid=0(root) gid=0(root) groups=0(root)"

        elif cmd == "uname":
            return "Linux honeytrace-server 5.15.0 x86_64 GNU/Linux"

        elif cmd == "ls":
            return "\n".join(
                self.filesystem.get(
                    self.current_directory, []
                )
            )

        elif cmd == "cd":
            if len(parts) < 2:
                self.current_directory = "/root"
                return ""

            target = parts[1]

            if target == "..":
                self.current_directory = "/"
                return ""

            if target in self.filesystem:
                self.current_directory = target
                return ""

            return f"bash: cd: {target}: No such directory"

        elif cmd == "help":
            return (
                "Available commands: whoami, pwd, hostname, "
                "id, uname, ls, cd, help, exit"
            )

        elif cmd == "exit":
            return "exit"

        else:
            return f"bash: {cmd}: command not found"