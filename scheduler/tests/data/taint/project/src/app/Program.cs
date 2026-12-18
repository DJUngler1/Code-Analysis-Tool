using System;
using System.Data.SqlClient;
using System.Diagnostics;
using Proc = System.Diagnostics.Process;

namespace App.Web
{
    public class Handler : BaseHandler
    {
        private SqlConnection conn;

        public void Run(string name, HttpRequest request)
        {
            var cmd = new SqlCommand("SELECT * FROM t WHERE n = '" + name + "'", conn);
            SqlCommand other = new SqlCommand();
            cmd.ExecuteReader();
            other.ExecuteNonQuery();
            Process.Start("sh", name);
            Proc.Start(name);
            string q = request.QueryString["x"];
            Helper(name);
            foreach (string s in list) { s.Trim(); }
            try { } catch (Exception e) { e.ToString(); }
            Console.WriteLine(name.ToUpper());
            System.IO.File.ReadAllText(name);
        }
        void Helper(string x) { }
    }
}
