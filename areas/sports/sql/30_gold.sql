SELECT matchID AS match_id, leagueSeason AS season, "group".groupOrderID AS matchday, replace(matchDateTimeUTC::VARCHAR, 'Z', '') AS starts_at, team1.teamName AS home,
       team2.teamName AS away, matchIsFinished AS finished, list_filter(matchResults, lambda r: r.resultTypeID = 2)[1].pointsTeam1 AS home_goals,
       list_filter(matchResults, lambda r: r.resultTypeID = 2)[1].pointsTeam2 AS away_goals
FROM raw
