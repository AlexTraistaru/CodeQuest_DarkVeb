package com.example.hacksie;
import androidx.annotation.NonNull;
import androidx.room.*;
@Entity(tableName="delegations",primaryKeys={"taskId","recipient"})
public class Delegation {
    @NonNull public String taskId="";
    @NonNull public String sender="";
    @NonNull public String recipient="";
    public long createdAt;
}
