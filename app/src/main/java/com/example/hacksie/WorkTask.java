package com.example.hacksie;
import androidx.annotation.NonNull;
import androidx.room.*;
@Entity(tableName="tasks")
public class WorkTask {
    @PrimaryKey @NonNull public String id="";
    @NonNull public String owner="";
    @NonNull public String title="";
    @NonNull public String description="";
    @NonNull public String deadline="";
    public boolean done;
}
