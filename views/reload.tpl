<!DOCTYPE html>
<html>

<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <script src="/styles/theme.js?v=theme-1"></script>
  <link rel="stylesheet" href="/styles/font-awesome/css/font-awesome.min.css" type="text/css">
  <link rel="stylesheet" href="/styles/bootstrap-4.3.1.css">
  <link rel="stylesheet" href="/styles/styles.css?v=theme-3" type="text/css">
  <link rel="shortcut icon" href="/styles/favicon.ico">
  <script src="/styles/jquery.min.js"></script>

  <script>
    $(document).ready(function(){
      setTimeout(function(){window.location.replace("/settings");}, 20000);
    });
  </script>

  <style>
    #blink {
      -webkit-animation: blink 2s linear infinite;
      animation: blink 2s linear infinite;
    }
    @-webkit-keyframes blink {
      0% { color: rgba(34, 34, 34, 1); }
      50% { color: rgba(34, 34, 34, 0); }
      100% { color: rgba(34, 34, 34, 1); }
    }
    @keyframes blink {
      0% { color: rgba(34, 34, 34, 1); }
      50% { color: rgba(34, 34, 34, 0); }
      100% { color: rgba(34, 34, 34, 1); }
    }
    html[data-theme="dark"] #blink {
      -webkit-animation-name: blink-dark;
      animation-name: blink-dark;
    }
    @-webkit-keyframes blink-dark {
      0% { color: rgba(241, 245, 249, 1); }
      50% { color: rgba(241, 245, 249, 0); }
      100% { color: rgba(241, 245, 249, 1); }
    }
    @keyframes blink-dark {
      0% { color: rgba(241, 245, 249, 1); }
      50% { color: rgba(241, 245, 249, 0); }
      100% { color: rgba(241, 245, 249, 1); }
    }
  </style>

</head>

<body>
  % include('navbar-top.tpl')
  <p>&nbsp;</p>

  <div style="text-align:center">
    <h4 id="blink"><b>Reload program. Wait 20 seconds...</b></h4>
  </div>

</body>

</html>
