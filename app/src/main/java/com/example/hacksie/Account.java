package com.example.hacksie;
import androidx.annotation.NonNull;
import androidx.room.*;
@Entity(tableName="accounts")
public class Account {
    @PrimaryKey @NonNull public String email="";
    @NonNull public String salt="";
    @NonNull public String passwordHash="";
}
