package app;

import java.sql.Connection;
import java.sql.Statement;

public class Repo {
    private final Connection conn;

    public Repo(Connection conn) { this.conn = conn; }

    public void find(String name) throws Exception {
        Statement st = conn.createStatement();
        st.executeQuery("SELECT * FROM t WHERE n = '" + name + "'");
    }
}
