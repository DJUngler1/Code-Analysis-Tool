package app;

import java.sql.Connection;
import java.sql.Statement;
import javax.servlet.http.HttpServletRequest;

public class Web {
    private Connection conn;

    public void handle(HttpServletRequest request) throws Exception {
        String name = request.getParameter("name");
        new Repo(conn).find(name);
    }
}
