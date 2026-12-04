package com.example.hacksie;
import androidx.room.*;
import java.util.List;
@Dao public interface Store {
    @Insert(onConflict=OnConflictStrategy.ABORT) void insertAccount(Account a);
    @Query("SELECT * FROM accounts WHERE email=:email") Account account(String email);
    @Query("SELECT email FROM accounts ORDER BY email") List<String> users();
    @Insert void insertTask(WorkTask task);
    @Update void updateTask(WorkTask task);
    @Query("SELECT * FROM tasks WHERE owner=:email OR id IN (SELECT taskId FROM delegations WHERE recipient=:email) ORDER BY done, title") List<WorkTask> tasks(String email);
    @Query("SELECT * FROM tasks WHERE id=:id") WorkTask task(String id);
    @Query("SELECT * FROM delegations WHERE taskId=:id ORDER BY createdAt, recipient") List<Delegation> edges(String id);
    @Insert void insertEdge(Delegation edge);
    @Query("DELETE FROM delegations WHERE taskId=:id") void deleteEdges(String id);
    @Query("DELETE FROM tasks WHERE id=:id") void deleteTask(String id);
}
