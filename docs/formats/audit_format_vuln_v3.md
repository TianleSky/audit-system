## GET /challenge/7/reset-password/{link}
auth: unknown

### Inputs
  - link (String, @PathVariable)

### Returns
  ResponseEntity<String>

### Handler
```java
L64  @GetMapping("/challenge/7/reset-password/{link}")
L65  public ResponseEntity<String> resetPassword(@PathVariable(value = "link") String link) {
L66    if (link.equals(ADMIN_PASSWORD_LINK)) {
L67      return ResponseEntity.accepted()
L68          .body(
L69              "<h1>Success!!</h1>"
L70                  + "<img src='/WebGoat/images/hi-five-cat.jpg'>"
L71                  + "<br/><br/>Here is your flag: "
L72                  + flags.getFlag(7));
L73    }
L74    return ResponseEntity.status(HttpStatus.I_AM_A_TEAPOT)
L75        .body("That is not the reset link for admin");
L76  }
```

### Callees (1)
```java
// --- getFlag (Flags.java:21) ---
L21  public Flag getFlag(int flagNumber) {
L22    return FLAGS.get(flagNumber);
L23  }
```

================================================================================

## GET /challenge/7/.git
auth: unknown

### Inputs
  (none)

### Returns
  ClassPathResource

### Handler
```java
L104  @GetMapping(value = "/challenge/7/.git", produces = MediaType.APPLICATION_OCTET_STREAM_VALUE)
L105  @ResponseBody
L106  public ClassPathResource git() {
L107    return new ClassPathResource("lessons/challenges/challenge7/git.zip");
L108  }
```

================================================================================

## POST /challenge/7
auth: unknown

### Inputs
  - email (String, @RequestParam)

### Returns
  AttackResult { feedbackArgs:Object[], outputArgs:Object[] }

### Handler
```java
L78   @PostMapping("/challenge/7")
L79   @ResponseBody
L80   public AttackResult sendPasswordResetLink(@RequestParam String email, HttpServletRequest request)
L81       throws URISyntaxException {
L82     if (StringUtils.hasText(email)) {
L83       String username = email.substring(0, email.indexOf("@"));
L84       if (StringUtils.hasText(username)) {
L85         URI uri = new URI(request.getRequestURL().toString());
L86         Email mail =
L87             Email.builder()
L88                 .title("Your password reset link for challenge 7")
L89                 .contents(
L90                     String.format(
L91                         TEMPLATE,
L92                         uri.getScheme() + "://" + uri.getHost(),
L93                         new PasswordResetLink().createPasswordReset(username, "webgoat")))
L94                 .sender("password-reset@webgoat-cloud.net")
L95                 .recipient(username)
L96                 .time(LocalDateTime.now())
L97                 .build();
L98         restTemplate.postForEntity(webWolfMailURL, mail, Object.class);
L99       }
L100    }
L101    return success(this).feedback("email.send").feedbackArgs(email).build();
L102  }
```

### Callees (3)
```java
// --- feedback (AttackResultBuilder.java:27) ---
L27  public AttackResultBuilder feedback(String resourceBundleKey) {
L28    this.feedbackResourceBundleKey = resourceBundleKey;
L29    return this;
L30  }

// --- build (AttackResultBuilder.java:47) ---
L47  public AttackResult build() {
L48    return new AttackResult(
L49            assignmentCompleted,
L50        feedbackResourceBundleKey,
L51        feedbackArgs,
L52        output,
L53        outputArgs,
L54        assignment.getClass().getSimpleName(),
L55        attemptWasMade);
L56  }

// --- success (AttackResultBuilder.java:73) ---
L73  public static AttackResultBuilder success(AssignmentEndpoint assignment) {
L74    return new AttackResultBuilder()
L75        .assignmentCompleted(true)
L76        .attemptWasMade()
L77        .feedback("assignment.solved")
L78        .assignment(assignment);
L79  }
```

================================================================================

## POST /challenge/1
auth: unknown

### Inputs
  - username (String, @RequestParam)
  - password (String, @RequestParam)

### Returns
  AttackResult { feedbackArgs:Object[], outputArgs:Object[] }

### Handler
```java
L28  @PostMapping("/challenge/1")
L29  @ResponseBody
L30  public AttackResult completed(@RequestParam String username, @RequestParam String password) {
L31    boolean ipAddressKnown = true;
L32    boolean passwordCorrect =
L33        "admin".equals(username)
L34            && PASSWORD
L35                .replace("1234", String.format("%04d", ImageServlet.PINCODE))
L36                .equals(password);
L37    if (passwordCorrect && ipAddressKnown) {
L38      return success(this).feedback("challenge.solved").feedbackArgs(flags.getFlag(1)).build();
L39    } else if (passwordCorrect) {
L40      return failed(this).feedback("ip.address.unknown").build();
L41    }
L42    return failed(this).build();
L43  }
```

### Callees (5)
```java
// --- feedback (AttackResultBuilder.java:27) ---
L27  public AttackResultBuilder feedback(String resourceBundleKey) {
L28    this.feedbackResourceBundleKey = resourceBundleKey;
L29    return this;
L30  }

// --- build (AttackResultBuilder.java:47) ---
L47  public AttackResult build() {
L48    return new AttackResult(
L49            assignmentCompleted,
L50        feedbackResourceBundleKey,
L51        feedbackArgs,
L52        output,
L53        outputArgs,
L54        assignment.getClass().getSimpleName(),
L55        attemptWasMade);
L56  }

// --- success (AttackResultBuilder.java:73) ---
L73  public static AttackResultBuilder success(AssignmentEndpoint assignment) {
L74    return new AttackResultBuilder()
L75        .assignmentCompleted(true)
L76        .attemptWasMade()
L77        .feedback("assignment.solved")
L78        .assignment(assignment);
L79  }

// --- failed (AttackResultBuilder.java:91) ---
L91  public static AttackResultBuilder failed(AssignmentEndpoint assignment) {
L92    return new AttackResultBuilder()
L93        .assignmentCompleted(false)
L94        .attemptWasMade()
L95        .feedback("assignment.not.solved")
L96        .assignment(assignment);
L97  }

// --- getFlag (Flags.java:21) ---
L21  public Flag getFlag(int flagNumber) {
L22    return FLAGS.get(flagNumber);
L23  }
```

================================================================================

## GET /challenge/8/vote/{stars}
auth: unknown

### Inputs
  - nrOfStars (int, @PathVariable)

### Returns
  ResponseEntity<?>

### Handler
```java
L40  @GetMapping(value = "/challenge/8/vote/{stars}", produces = MediaType.APPLICATION_JSON_VALUE)
L41  @ResponseBody
L42  public ResponseEntity<?> vote(
L43      @PathVariable(value = "stars") int nrOfStars, HttpServletRequest request) {
L44    // Simple implementation of VERB Based Authentication
L45    String msg = "";
L46    if (request.getMethod().equals("GET")) {
L47      var json =
L48          Map.of("error", true, "message", "Sorry but you need to login first in order to vote");
L49      return ResponseEntity.status(200).body(json);
L50    }
L51    Integer allVotesForStar = votes.getOrDefault(nrOfStars, 0);
L52    votes.put(nrOfStars, allVotesForStar + 1);
L53    return ResponseEntity.ok()
L54        .header("X-FlagController", "Thanks for voting, your flag is: " + flags.getFlag(8))
L55        .build();
L56  }
```

### Callees (1)
```java
// --- getFlag (Flags.java:21) ---
L21  public Flag getFlag(int flagNumber) {
L22    return FLAGS.get(flagNumber);
L23  }
```

================================================================================

## POST /challenge/5
auth: unknown

### Inputs
  - username_login (String, @RequestParam)
  - password_login (String, @RequestParam)

### Returns
  AttackResult { feedbackArgs:Object[], outputArgs:Object[] }

### Handler
```java
L32  @PostMapping("/challenge/5")
L33  @ResponseBody
L34  public AttackResult login(
L35      @RequestParam String username_login, @RequestParam String password_login) throws Exception {
L36    if (!StringUtils.hasText(username_login) || !StringUtils.hasText(password_login)) {
L37      return failed(this).feedback("required4").build();
L38    }
L39    if (!"Larry".equals(username_login)) {
L40      return failed(this).feedback("user.not.larry").feedbackArgs(username_login).build();
L41    }
L42    try (var connection = dataSource.getConnection()) {
L43      PreparedStatement statement =
L44          connection.prepareStatement(
L45              "select password from challenge_users where userid = '"
L46                  + username_login
L47                  + "' and password = '"
L48                  + password_login
L49                  + "'");
L50      ResultSet resultSet = statement.executeQuery();
L51  
L52      if (resultSet.next()) {
L53        return success(this).feedback("challenge.solved").feedbackArgs(flags.getFlag(5)).build();
L54      } else {
L55        return failed(this).feedback("challenge.close").build();
L56      }
L57    }
L58  }
```

### Callees (5)
```java
// --- feedback (AttackResultBuilder.java:27) ---
L27  public AttackResultBuilder feedback(String resourceBundleKey) {
L28    this.feedbackResourceBundleKey = resourceBundleKey;
L29    return this;
L30  }

// --- build (AttackResultBuilder.java:47) ---
L47  public AttackResult build() {
L48    return new AttackResult(
L49            assignmentCompleted,
L50        feedbackResourceBundleKey,
L51        feedbackArgs,
L52        output,
L53        outputArgs,
L54        assignment.getClass().getSimpleName(),
L55        attemptWasMade);
L56  }

// --- success (AttackResultBuilder.java:73) ---
L73  public static AttackResultBuilder success(AssignmentEndpoint assignment) {
L74    return new AttackResultBuilder()
L75        .assignmentCompleted(true)
L76        .attemptWasMade()
L77        .feedback("assignment.solved")
L78        .assignment(assignment);
L79  }

// --- failed (AttackResultBuilder.java:91) ---
L91  public static AttackResultBuilder failed(AssignmentEndpoint assignment) {
L92    return new AttackResultBuilder()
L93        .assignmentCompleted(false)
L94        .attemptWasMade()
L95        .feedback("assignment.not.solved")
L96        .assignment(assignment);
L97  }

// --- getFlag (Flags.java:21) ---
L21  public Flag getFlag(int flagNumber) {
L22    return FLAGS.get(flagNumber);
L23  }
```

================================================================================

## GET /challenge/8/votes/
auth: unknown

### Inputs
  (none)

### Returns
  ResponseEntity<?>

### Handler
```java
L58  @GetMapping("/challenge/8/votes/")
L59  public ResponseEntity<?> getVotes() {
L60    return ResponseEntity.ok(
L61        votes.entrySet().stream()
L62            .collect(Collectors.toMap(e -> "" + e.getKey(), e -> e.getValue())));
L63  }
```

================================================================================

## GET /challenge/8/votes/average
auth: unknown

### Inputs
  (none)

### Returns
  ResponseEntity<Map<String, Integer>>

### Handler
```java
L65  @GetMapping("/challenge/8/votes/average")
L66  public ResponseEntity<Map<String, Integer>> average() {
L67    int totalNumberOfVotes = votes.values().stream().mapToInt(i -> i.intValue()).sum();
L68    int categories =
L69        votes.entrySet().stream()
L70            .mapToInt(e -> e.getKey() * e.getValue())
L71            .reduce(0, (a, b) -> a + b);
L72    var json = Map.of("average", (int) Math.ceil((double) categories / totalNumberOfVotes));
L73    return ResponseEntity.ok(json);
L74  }
```

================================================================================

## GET /challenge/8/notUsed
auth: unknown

### Inputs
  (none)

### Returns
  AttackResult { feedbackArgs:Object[], outputArgs:Object[] }

### Handler
```java
L76  @GetMapping("/challenge/8/notUsed")
L77  public AttackResult notUsed() {
L78    throw new IllegalStateException("Should never be called, challenge specific method");
L79  }
```

================================================================================

## POST xxe/blind
auth: unknown

### Inputs
  - commentStr (String, @RequestBody)

### Returns
  AttackResult { feedbackArgs:Object[], outputArgs:Object[] }

### Handler
```java
L67  @PostMapping(path = "xxe/blind", consumes = ALL_VALUE, produces = APPLICATION_JSON_VALUE)
L68  @ResponseBody
L69  public AttackResult addComment(
L70      @RequestBody String commentStr, @AuthenticationPrincipal WebGoatUser user) {
L71    var fileContentsForUser = userToFileContents.getOrDefault(user, "");
L72  
L73    // Solution is posted by the user as a separate comment
L74    if (commentStr.contains(fileContentsForUser)) {
L75      return success(this).build();
L76    }
L77  
L78    try {
L79      Comment comment = comments.parseXml(commentStr, false);
L80      if (fileContentsForUser.contains(comment.getText())) {
L81        comment.setText("Nice try, you need to send the file to WebWolf");
L82      }
L83      comments.addComment(comment, user, false);
L84    } catch (Exception e) {
L85      return failed(this).output(e.toString()).build();
L86    }
L87    return failed(this).build();
L88  }
```

### Callees (7)
```java
// --- build (AttackResultBuilder.java:47) ---
L47  public AttackResult build() {
L48    return new AttackResult(
L49            assignmentCompleted,
L50        feedbackResourceBundleKey,
L51        feedbackArgs,
L52        output,
L53        outputArgs,
L54        assignment.getClass().getSimpleName(),
L55        attemptWasMade);
L56  }

// --- success (AttackResultBuilder.java:73) ---
L73  public static AttackResultBuilder success(AssignmentEndpoint assignment) {
L74    return new AttackResultBuilder()
L75        .assignmentCompleted(true)
L76        .attemptWasMade()
L77        .feedback("assignment.solved")
L78        .assignment(assignment);
L79  }

// --- failed (AttackResultBuilder.java:91) ---
L91  public static AttackResultBuilder failed(AssignmentEndpoint assignment) {
L92    return new AttackResultBuilder()
L93        .assignmentCompleted(false)
L94        .attemptWasMade()
L95        .feedback("assignment.not.solved")
L96        .assignment(assignment);
L97  }

// --- parseXml (CommentsCache.java:68) ---
L68  protected Comment parseXml(String xml, boolean securityEnabled)
L69      throws XMLStreamException, JAXBException {
L70    var jc = JAXBContext.newInstance(Comment.class);
L71    var xif = XMLInputFactory.newInstance();
L72  
L73    // TODO fix me disabled for now.
L74    if (securityEnabled) {
L75      xif.setProperty(XMLConstants.ACCESS_EXTERNAL_DTD, ""); // Compliant
L76      xif.setProperty(XMLConstants.ACCESS_EXTERNAL_SCHEMA, ""); // compliant
L77    }
L78  
L79    var xsr = xif.createXMLStreamReader(new StringReader(xml));
L80  
L81    var unmarshaller = jc.createUnmarshaller();
L82    return (Comment) unmarshaller.unmarshal(xsr);
L83  }

// --- addComment (CommentsCache.java:85) ---
L85  public void addComment(Comment comment, WebGoatUser user, boolean visibleForAllUsers) {
L86    comment.setDateTime(LocalDateTime.now().format(fmt));
L87    comment.setUser(user.getUsername());
L88    if (visibleForAllUsers) {
L89      comments.add(comment);
L90    } else {
L91      var comments = userComments.getOrDefault(user.getUsername(), new Comments());
L92      comments.add(comment);
L93      userComments.put(user, comments);
L94    }
L95  }

// --- feedback (AttackResultBuilder.java:27) ---
L27  public AttackResultBuilder feedback(String resourceBundleKey) {
L28    this.feedbackResourceBundleKey = resourceBundleKey;
L29    return this;
L30  }

// --- getUsername (WebGoatUser.java:59) ---
L59  public String getUsername() {
L60    return this.username;
L61  }
```